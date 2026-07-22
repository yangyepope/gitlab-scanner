"""系统框架检测(确定性,不调 LLM)——系统画像四维之一。

从源码派生框架 / 技术栈 / 架构分层,这是平台此前唯一没有的一块:
  - language:复用 dispatch.detector.detect_languages(不重造)。
  - build_tool + framework + version + 关键依赖:解析 pom.xml / build.gradle。
  - layers:按 Spring 注解 + 包名启发把类分到 controller/service/repository/...。

全部 best-effort:解析失败某块就留空,不抛穿(builder 负责兜底)。非 Java
仓库:framework 回落到 manifest 声明、layers 为空。所有文件遍历都有上限,避免
在超大 monorepo 里拖垮扫描。
"""
from __future__ import annotations

import logging
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from xml.etree import ElementTree as ET

from app.services.dispatch.detector import detect_languages

logger = logging.getLogger(__name__)

# 遍历上限(与 detector 的采样上限同量级),防超大仓库拖垮扫描。
_MAX_JAVA_FILES = 5000
_HEAD_BYTES = 4096  # 每个 java 文件只读头部找注解 + package

# 构建产物 / 依赖目录,分层与依赖解析都跳过。
_SKIP_DIRS = frozenset({
    "target", "build", "out", "bin", ".git", "node_modules", ".gradle",
    "test", "tests", "generated-sources",
})

# Spring 注解 → 架构层。顺序即优先级(一个类命中第一个即归该层)。
# 作为 PROFILE_VERSION 指纹输入之一(见 version.py):改这里 = 逻辑变 = 旧画像失效。
LAYER_RULES: tuple[tuple[str, str], ...] = (
    ("controller", r"@(RestController|Controller|FeignClient)\b"),
    ("repository", r"@(Repository|Mapper)\b"),
    ("service", r"@Service\b"),
    ("config", r"@(Configuration|EnableAutoConfiguration|SpringBootApplication)\b"),
    ("entity", r"@(Entity|Table|Document)\b"),
    ("component", r"@Component\b"),
)
_LAYER_PATTERNS = [(name, re.compile(pat)) for name, pat in LAYER_RULES]
_PACKAGE_RE = re.compile(r"^\s*package\s+([\w.]+)\s*;", re.MULTILINE)

# 关注的关键依赖(命中即高亮;其余依赖仍全量收集但不标 key)。仅作展示提示,
# 不做 CVE 判断(那是 Trivy/DependencyCheck 的活)。
_KEY_DEP_HINTS = (
    "spring-boot", "spring-security", "spring-cloud", "mybatis", "shiro",
    "fastjson", "jackson", "log4j", "shardingsphere", "dubbo", "netty",
    "redis", "kafka", "rocketmq", "xxl-job", "druid", "hibernate",
)


@dataclass
class FrameworkFacts:
    languages: list[dict] = field(default_factory=list)   # [{language, file_count}]
    primary_language: str | None = None
    framework: str | None = None
    framework_version: str | None = None
    build_tool: str | None = None                         # maven | gradle | None
    key_dependencies: list[dict] = field(default_factory=list)  # [{group,name,version,key}]
    layers: list[dict] = field(default_factory=list)      # [{name, packages[], file_count}]

    def to_dict(self) -> dict:
        return asdict(self)


def detect_framework(
    code_root: Path,
    *,
    declared_language: str | None = None,
    declared_framework: str | None = None,
) -> FrameworkFacts:
    """从 code_root 派生 FrameworkFacts。任何一块失败只留空,不抛穿。"""
    facts = FrameworkFacts()

    # 1) 语言(复用检测器,不重造)
    try:
        det = detect_languages(code_root, declared=declared_language)
        facts.languages = [
            {"language": s.language, "file_count": s.file_count}
            for s in det.languages
        ]
        facts.primary_language = det.primary or declared_language
    except OSError:
        logger.warning("system-profile: language detection failed", exc_info=True)
        facts.primary_language = declared_language

    # 2) 构建工具 + 框架 + 版本 + 依赖
    try:
        _detect_build_and_deps(code_root, facts)
    except (OSError, ET.ParseError):
        logger.warning("system-profile: build-file parse failed", exc_info=True)

    # framework 兜底:未从构建文件推出则用 manifest 声明。
    if not facts.framework and declared_framework:
        facts.framework = declared_framework

    # 3) 架构分层(Java 注解启发)
    try:
        facts.layers = _detect_layers(code_root)
    except OSError:
        logger.warning("system-profile: layer detection failed", exc_info=True)

    return facts


def _local(tag: str) -> str:
    """Strip the XML namespace ('{ns}artifactId' → 'artifactId')."""
    return tag.rsplit("}", 1)[-1]


def _detect_build_and_deps(code_root: Path, facts: FrameworkFacts) -> None:
    poms = [
        p for p in code_root.rglob("pom.xml")
        if not any(part in _SKIP_DIRS for part in p.relative_to(code_root).parts)
    ]
    if poms:
        facts.build_tool = "maven"
        _parse_poms(poms, facts)
        return

    gradles = [
        p for p in code_root.rglob("build.gradle*")
        if not any(part in _SKIP_DIRS for part in p.relative_to(code_root).parts)
    ]
    if gradles:
        facts.build_tool = "gradle"
        _parse_gradle(gradles, facts)


def _resolve(v: str | None, props: dict[str, str], _depth: int = 0) -> str | None:
    """Expand a Maven `${prop}` reference against collected <properties>.
    Returns None if the value is empty or stays an unresolved placeholder
    (so we never surface a raw `${...}` as a version)."""
    if not v:
        return None
    if v.startswith("${") and v.endswith("}") and _depth < 5:
        key = v[2:-1]
        if key in props:
            return _resolve(props[key], props, _depth + 1)
        return None  # unresolved placeholder → treat as unknown
    return v if "${" not in v else None


def _parse_poms(poms: list[Path], facts: FrameworkFacts) -> None:
    seen: set[tuple[str, str]] = set()
    deps: list[dict] = []
    spring_version: str | None = None
    props: dict[str, str] = {}
    roots: list = []

    # First pass: collect <properties> across all poms (for ${...} resolution)
    # and the spring-boot version from parent / property.
    for pom in poms:
        try:
            root = ET.parse(pom).getroot()
        except (OSError, ET.ParseError):
            continue
        roots.append(root)
        for props_el in root.iter():
            if _local(props_el.tag) != "properties":
                continue
            for p in props_el:
                if p.text:
                    props[_local(p.tag)] = p.text.strip()

    for root in roots:
        # spring-boot version — <parent> spring-boot-starter-parent, or a
        # <spring-boot.version> property (resolved), whichever we hit first.
        for parent in root.iter():
            if _local(parent.tag) != "parent":
                continue
            pa = {_local(c.tag): (c.text or "").strip() for c in parent}
            if pa.get("artifactId") == "spring-boot-starter-parent":
                spring_version = spring_version or _resolve(pa.get("version"), props)
        for key in ("spring-boot.version", "spring.boot.version"):
            if not spring_version and key in props:
                spring_version = _resolve(props[key], props)

        for dep in root.iter():
            if _local(dep.tag) != "dependency":
                continue
            d = {_local(c.tag): (c.text or "").strip() for c in dep}
            group = d.get("groupId", "")
            name = d.get("artifactId", "")
            if not name or (group, name) in seen:
                continue
            seen.add((group, name))
            ver = _resolve(d.get("version"), props)
            if "spring-boot" in name and not spring_version and ver:
                spring_version = ver
            deps.append({
                "group": group,
                "name": name,
                "version": ver,
                "key": any(h in name for h in _KEY_DEP_HINTS),
            })

    _finalize_deps(facts, deps, spring_version)


def _parse_gradle(gradles: list[Path], facts: FrameworkFacts) -> None:
    dep_re = re.compile(
        r"""(?:implementation|api|compile|runtimeOnly|compileOnly)\s*"""
        r"""[('"]+([\w.\-]+):([\w.\-]+)(?::([\w.\-]+))?""",
    )
    boot_plugin_re = re.compile(
        r"""org\.springframework\.boot['"]?\s*version\s*['"]([\w.\-]+)['"]""",
    )
    seen: set[tuple[str, str]] = set()
    deps: list[dict] = []
    spring_version: str | None = None

    for g in gradles:
        try:
            text = g.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        m = boot_plugin_re.search(text)
        if m:
            spring_version = spring_version or m.group(1)
        for group, name, version in dep_re.findall(text):
            if (group, name) in seen:
                continue
            seen.add((group, name))
            deps.append({
                "group": group,
                "name": name,
                "version": version or None,
                "key": any(h in name for h in _KEY_DEP_HINTS),
            })

    _finalize_deps(facts, deps, spring_version)


def _finalize_deps(
    facts: FrameworkFacts, deps: list[dict], spring_version: str | None,
) -> None:
    if spring_version:
        facts.framework = facts.framework or "Spring Boot"
        facts.framework_version = spring_version
    elif any("spring" in d["name"] for d in deps):
        facts.framework = facts.framework or "Spring"
    # key deps first, then the rest; cap so a huge pom doesn't bloat the row.
    deps.sort(key=lambda d: (not d["key"], d["name"]))
    facts.key_dependencies = deps[:60]


def _detect_layers(code_root: Path) -> list[dict]:
    counts: dict[str, int] = {}
    packages: dict[str, set[str]] = {}
    seen = 0

    for jf in code_root.rglob("*.java"):
        if seen >= _MAX_JAVA_FILES:
            break
        if any(part in _SKIP_DIRS for part in jf.relative_to(code_root).parts):
            continue
        seen += 1
        try:
            with jf.open("r", encoding="utf-8", errors="replace") as fh:
                head = fh.read(_HEAD_BYTES)
        except OSError:
            continue
        for name, pat in _LAYER_PATTERNS:
            if pat.search(head):
                counts[name] = counts.get(name, 0) + 1
                pm = _PACKAGE_RE.search(head)
                if pm:
                    packages.setdefault(name, set()).add(pm.group(1))
                break  # one layer per class (first match wins)

    return [
        {
            "name": name,
            "file_count": counts[name],
            "packages": sorted(packages.get(name, set()))[:8],
        }
        for name in sorted(counts, key=lambda n: counts[n], reverse=True)
    ]
