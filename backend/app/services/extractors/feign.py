"""Feign client interface extractor — Step 4A outbound API catalog.

Walks the code root and finds every `@FeignClient` interface declaration.
Each interface represents an outbound API contract:

  @FeignClient(value = "tap", url = "${service.url.tap:}")
  public interface TenantClient {
      @GetMapping("/tenant/enable/list")
      Response<List<TenantVo>> listEnableTenant();
  }

For each interface, extracts:
  - target_service:  from `value` or `name` (preferred) — "tap"
  - base_url:        from `url`, as-written
  - resolution:      "literal" / "variable" / "unresolved"
  - description:     interface-level Javadoc
  - methods:         one ExtractedFeignMethod per declared method, with
                     http_method / path / handler_method / description

Path constants are resolved through the same constant-map mechanism the
Spring extractor uses — see spring.py for the resolver design.

Limitations (intentional, documented):
  - String concatenation in url/path (e.g. `BASE + EXT`) → unresolved
  - Static method calls (e.g. `OidcEndpoints.tokenEndpoint()`) → unresolved
  - import-static unqualified constant references → unresolved
  - Inner-class @FeignClient declarations are not detected
"""
from __future__ import annotations

import logging
import re
from pathlib import Path

from .base import ExtractedFeignInterface, ExtractedFeignMethod
from ._description import extract_description
from .spring import (
    _RE_MAPPING,
    _RE_PATH_TOKEN,
    _find_following_method_name,
    _is_test_path,
    _join_path,
    _parse_methods_from_args,
    _parse_paths_from_args,
    MAPPING_ANNOTATIONS,
    SpringExtractor,
)

logger = logging.getLogger(__name__)

_RE_FEIGN_CLIENT = re.compile(
    r"@FeignClient\s*\(([^)]*)\)", re.DOTALL
)
_RE_INTERFACE_DECL = re.compile(
    r"^\s*(?:public\s+|abstract\s+)*interface\s+(\w+)", re.MULTILINE
)
_RE_PACKAGE = re.compile(r"^\s*package\s+([\w.]+)\s*;", re.MULTILINE)


class FeignExtractor:
    """Extracts `@FeignClient` interface declarations from a Java code root."""

    def extract(self, code_root: Path) -> list[ExtractedFeignInterface]:
        # Reuse the constant map built by SpringExtractor.
        const_map = SpringExtractor._build_constant_map(code_root)

        results: list[ExtractedFeignInterface] = []
        for java_file in code_root.rglob("*.java"):
            if _is_test_path(java_file):
                continue
            try:
                ext = self._extract_file(java_file, code_root, const_map)
                if ext is not None:
                    results.append(ext)
            except Exception as exc:
                logger.warning("feign extractor: failed %s: %s", java_file, exc)
                continue
        return results

    def _extract_file(
        self,
        file: Path,
        code_root: Path,
        const_map: dict[str, str],
    ) -> ExtractedFeignInterface | None:
        text = file.read_text(encoding="utf-8", errors="replace")

        feign_match = _RE_FEIGN_CLIENT.search(text)
        if not feign_match:
            return None

        interface_match = _RE_INTERFACE_DECL.search(text)
        if not interface_match:
            return None
        interface_name = interface_match.group(1)
        interface_pos = interface_match.start()

        package_match = _RE_PACKAGE.search(text)
        package = package_match.group(1) if package_match else ""
        interface_fqn = (
            f"{package}.{interface_name}" if package else interface_name
        )

        feign_args = feign_match.group(1)
        target_service = _parse_feign_target_service(feign_args)
        base_url, resolution = _parse_feign_base_url(feign_args)

        # Class-level @RequestMapping prefix (rare on Feign, but allowed)
        class_prefix = self._extract_class_prefix(
            text[:interface_pos], const_map
        )

        relative = file.relative_to(code_root) if file.is_relative_to(code_root) else file

        line_number = text.count("\n", 0, feign_match.start()) + 1
        description = extract_description(text, feign_match.start())

        methods = self._find_methods(
            text, interface_pos, class_prefix, const_map
        )

        return ExtractedFeignInterface(
            interface_fqn=interface_fqn,
            target_service=target_service,
            base_url=base_url,
            resolution=resolution,
            file_path=str(relative),
            line_number=line_number,
            description=description,
            methods=methods,
        )

    @staticmethod
    def _extract_class_prefix(
        header_text: str, const_map: dict[str, str]
    ) -> str:
        matches = list(_RE_MAPPING.finditer(header_text))
        request_mappings = [m for m in matches if m.group(1) == "RequestMapping"]
        if not request_mappings:
            return ""
        last = request_mappings[-1]
        args = last.group(2) or ""
        paths = _parse_paths_from_args(args, const_map)
        return paths[0] if paths else ""

    def _find_methods(
        self,
        text: str,
        body_start: int,
        class_prefix: str,
        const_map: dict[str, str],
    ) -> list[ExtractedFeignMethod]:
        results: list[ExtractedFeignMethod] = []
        for m in _RE_MAPPING.finditer(text, pos=body_start):
            annotation_name = m.group(1)
            args = m.group(2) or ""

            if annotation_name == "RequestMapping":
                methods = _parse_methods_from_args(args)
                if not methods:
                    methods = MAPPING_ANNOTATIONS["RequestMapping"]
            else:
                methods = MAPPING_ANNOTATIONS[annotation_name]

            paths = _parse_paths_from_args(args, const_map)
            if not paths:
                paths = [""]

            handler_method = _find_following_method_name(text, m.end())
            if handler_method is None:
                continue

            line_number = text.count("\n", 0, m.start()) + 1
            description = extract_description(text, m.start())

            for http_method in methods:
                for sub_path in paths:
                    full_path = _join_path(class_prefix, sub_path)
                    results.append(ExtractedFeignMethod(
                        http_method=http_method,
                        path=full_path or "/",
                        handler_method=handler_method,
                        line_number=line_number,
                        description=description,
                    ))
        return results


# ── @FeignClient arg parsing ─────────────────────────────────────────


_RE_FEIGN_VALUE = re.compile(
    r'\b(value|name)\s*=\s*"([^"]*)"'
)
_RE_FEIGN_URL = re.compile(
    r'\burl\s*=\s*"([^"]*)"'
)


def _parse_feign_target_service(args: str) -> str | None:
    """Pull `value="x"` or `name="x"` from @FeignClient args.

    If both are present, `value` wins (matches Spring Cloud aliasing).
    """
    candidates: dict[str, str] = {}
    for m in _RE_FEIGN_VALUE.finditer(args):
        candidates[m.group(1)] = m.group(2)
    return candidates.get("value") or candidates.get("name")


def _parse_feign_base_url(args: str) -> tuple[str | None, str]:
    """Pull the `url="..."` arg and classify its resolution.

    Returns (base_url_as_written, resolution).

    Resolution:
      - "literal":    plain URL, e.g. "http://placeholder"
      - "variable":   contains ${...}, e.g. "${service.url.tap:}"
      - "unresolved": no url= present at all, OR url is computed (no quoted form)
    """
    m = _RE_FEIGN_URL.search(args)
    if not m:
        return None, "unresolved"
    url = m.group(1)
    if "${" in url:
        return url, "variable"
    if not url:
        return url, "unresolved"  # empty literal
    return url, "literal"
