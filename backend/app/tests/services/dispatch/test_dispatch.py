"""Tests for language detector + extractor registry — ADR-0015 §2."""
from __future__ import annotations

from pathlib import Path

import pytest

from app.services.dispatch import (
    DetectionResult,
    ExtractorRegistry,
    build_default_registry,
    detect_languages,
)
from app.services.extractors import (
    ExtractedFeignInterface,
    ExtractedInterface,
    FeignExtractor,
    SpringExtractor,
)


def write(root: Path, rel: str, content: str = "") -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return p


# ── LanguageDetector ────────────────────────────────────────────────


def test_detect_empty_returns_no_languages(tmp_path: Path) -> None:
    result = detect_languages(tmp_path)
    assert result.languages == ()
    assert result.primary is None


def test_detect_nonexistent_path(tmp_path: Path) -> None:
    result = detect_languages(tmp_path / "ghost")
    assert result.languages == ()
    assert result.primary is None


def test_detect_pure_java(tmp_path: Path) -> None:
    write(tmp_path, "src/A.java", "class A{}")
    write(tmp_path, "src/B.java", "class B{}")
    result = detect_languages(tmp_path)
    assert result.primary == "java"
    [java] = result.languages
    assert java.language == "java"
    assert java.file_count == 2


def test_detect_pure_python(tmp_path: Path) -> None:
    write(tmp_path, "app/main.py", "x = 1")
    write(tmp_path, "app/util.py", "y = 2")
    result = detect_languages(tmp_path)
    assert result.primary == "python"
    [py] = result.languages
    assert py.file_count == 2


def test_detect_mixed_languages_picks_bigger(tmp_path: Path) -> None:
    write(tmp_path, "src/A.java", "x" * 10_000)
    write(tmp_path, "scripts/util.py", "y" * 200)
    result = detect_languages(tmp_path)
    assert result.primary == "java"
    langs = sorted(s.language for s in result.languages)
    assert langs == ["java", "python"]


def test_detect_build_file_only_no_source(tmp_path: Path) -> None:
    """pom.xml alone → java detected with file_count=0."""
    write(tmp_path, "pom.xml", "<project/>")
    result = detect_languages(tmp_path)
    assert result.primary == "java"
    [java] = result.languages
    assert java.file_count == 0


def test_detect_build_file_plus_source(tmp_path: Path) -> None:
    write(tmp_path, "pom.xml", "<project/>")
    write(tmp_path, "src/A.java", "class A{}")
    result = detect_languages(tmp_path)
    assert result.primary == "java"
    [java] = result.languages
    assert java.file_count == 1


def test_declared_wins_when_present(tmp_path: Path) -> None:
    write(tmp_path, "src/A.java", "class A{}")
    result = detect_languages(tmp_path, declared="java")
    assert result.primary == "java"
    assert result.declared == "java"


def test_declared_overrides_detection_primary(tmp_path: Path) -> None:
    """If declared='python' but more Java files exist, primary still python."""
    write(tmp_path, "src/A.java", "x" * 10_000)
    write(tmp_path, "x.py", "y")
    result = detect_languages(tmp_path, declared="python")
    assert result.primary == "python"


def test_declared_language_added_even_if_not_detected(tmp_path: Path) -> None:
    """Manifest claims python but no .py files — keep it in the result."""
    write(tmp_path, "src/A.java", "class A{}")
    result = detect_languages(tmp_path, declared="python")
    assert result.primary == "python"
    langs = sorted(s.language for s in result.languages)
    assert "python" in langs
    py = next(s for s in result.languages if s.language == "python")
    assert py.file_count == 0


def test_skips_noisy_dirs(tmp_path: Path) -> None:
    """node_modules / target / vendor / __pycache__ are ignored."""
    write(tmp_path, "src/A.java", "x")
    write(tmp_path, "node_modules/lodash/index.js", "y")
    write(tmp_path, "target/Foo.class.java", "z")   # in skip dir, not counted
    write(tmp_path, "__pycache__/a.py", "w")
    result = detect_languages(tmp_path)
    assert result.primary == "java"
    # node_modules' .js + __pycache__'s .py + target's .java all skipped
    assert all(s.language == "java" and s.file_count == 1 for s in result.languages)


def test_typescript_distinct_from_javascript(tmp_path: Path) -> None:
    write(tmp_path, "src/x.ts", "")
    write(tmp_path, "src/y.tsx", "")
    write(tmp_path, "src/z.js", "")
    result = detect_languages(tmp_path)
    langs = sorted(s.language for s in result.languages)
    assert langs == ["javascript", "typescript"]


def test_tsconfig_marks_typescript(tmp_path: Path) -> None:
    write(tmp_path, "tsconfig.json", "{}")
    result = detect_languages(tmp_path)
    assert "typescript" in [s.language for s in result.languages]


def test_csproj_marks_csharp(tmp_path: Path) -> None:
    write(tmp_path, "MyApp.csproj", "")
    result = detect_languages(tmp_path)
    assert result.primary == "csharp"


def test_go_mod_marks_go(tmp_path: Path) -> None:
    write(tmp_path, "go.mod", "module x")
    result = detect_languages(tmp_path)
    assert result.primary == "go"


def test_python_setup_py_marks_python(tmp_path: Path) -> None:
    write(tmp_path, "setup.py", "")
    result = detect_languages(tmp_path)
    assert result.primary == "python"


# ── ExtractorRegistry ───────────────────────────────────────────────


class _StubExtractor:
    """Minimal Extractor for testing."""

    def __init__(self, name: str):
        self.name = name

    def extract(self, code_root: Path):
        return []


def test_registry_register_and_keys() -> None:
    r = ExtractorRegistry()
    r.register("java/spring", _StubExtractor("a"))
    r.register("python/fastapi", _StubExtractor("b"))
    assert r.keys() == ["java/spring", "python/fastapi"]


def test_registry_key_format_validation() -> None:
    r = ExtractorRegistry()
    with pytest.raises(ValueError, match="language/framework"):
        r.register("javaspring", _StubExtractor("a"))


def test_registry_overwrite_warns(caplog: pytest.LogCaptureFixture) -> None:
    r = ExtractorRegistry()
    r.register("java/spring", _StubExtractor("a"))
    with caplog.at_level("WARNING"):
        r.register("java/spring", _StubExtractor("b"))
    assert any("overwriting" in rec.message for rec in caplog.records)


def test_dispatch_returns_only_matching_languages() -> None:
    r = ExtractorRegistry()
    java_a = _StubExtractor("java_a")
    java_b = _StubExtractor("java_b")
    py = _StubExtractor("py")
    r.register("java/spring", java_a)
    r.register("java/feign", java_b)
    r.register("python/fastapi", py)

    # Java-only detection
    from app.services.dispatch.detector import LanguageStats
    detection = DetectionResult(
        languages=(LanguageStats("java", 5, 1000),),
        primary="java",
        declared=None,
    )
    chosen = r.dispatch_for(detection)
    assert sorted(k for k, _ in chosen) == ["java/feign", "java/spring"]


def test_dispatch_includes_declared_language() -> None:
    r = ExtractorRegistry()
    r.register("python/fastapi", _StubExtractor("py"))

    from app.services.dispatch.detector import LanguageStats
    # Detected only Java, but manifest declares python — declared lang's
    # extractors should still be picked
    detection = DetectionResult(
        languages=(LanguageStats("java", 3, 500),),
        primary="python",
        declared="python",
    )
    chosen = r.dispatch_for(detection)
    assert [k for k, _ in chosen] == ["python/fastapi"]


def test_dispatch_no_match_returns_empty() -> None:
    r = ExtractorRegistry()
    r.register("java/spring", _StubExtractor("a"))

    from app.services.dispatch.detector import LanguageStats
    detection = DetectionResult(
        languages=(LanguageStats("go", 5, 1000),),
        primary="go",
        declared=None,
    )
    assert r.dispatch_for(detection) == []


def test_unsupported_languages_reports_correctly() -> None:
    r = ExtractorRegistry()
    r.register("java/spring", _StubExtractor("a"))

    from app.services.dispatch.detector import LanguageStats
    detection = DetectionResult(
        languages=(
            LanguageStats("java", 5, 1000),
            LanguageStats("go", 3, 500),
            LanguageStats("ruby", 1, 100),
        ),
        primary="java",
        declared=None,
    )
    unsupported = r.unsupported_languages(detection)
    assert sorted(unsupported) == ["go", "ruby"]


def test_build_default_registry_has_java_extractors() -> None:
    """Production registry must register both Java extractors."""
    r = build_default_registry()
    keys = r.keys()
    assert "java/spring" in keys
    assert "java/feign" in keys
    # The actual extractors should be the production classes
    spring = next(e for k, e in r.dispatch_for(
        DetectionResult(
            languages=(),
            primary="java",
            declared="java",
        )
    ) if k == "java/spring")
    assert isinstance(spring, SpringExtractor)


def test_build_default_registry_has_all_phase1_extractors() -> None:
    """Production registry must register the 5 Phase-1 multi-language
    extractors (FastAPI, Flask, Express, NestJS, Gin) — see ADR-0015 §3."""
    r = build_default_registry()
    keys = r.keys()
    # Python
    assert "python/fastapi" in keys
    assert "python/flask" in keys
    # JS/TS — both languages map to the same extractor instances
    assert "javascript/express" in keys
    assert "javascript/nestjs" in keys
    assert "typescript/express" in keys
    assert "typescript/nestjs" in keys
    # Go
    assert "go/gin" in keys


def test_unregister_removes_entry() -> None:
    r = ExtractorRegistry()
    r.register("java/spring", _StubExtractor("a"))
    r.unregister("java/spring")
    assert r.keys() == []
    # Unregistering nonexistent is a no-op
    r.unregister("python/nonexistent")
