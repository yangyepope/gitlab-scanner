"""Outbound call-site extractor — the missing half of the cross-service graph.

`FeignExtractor` records outbound *contracts* ("service A declares a client
to B"). This module records the actual *call sites* in a service's own code,
which is what `service_outbound_calls` stores and what the cross-service
topology (cross_service_links) is computed from.

Two sources, matching the Spring microservice call surface:

  1. Feign invocations — `tenantClient.listEnableTenant(...)`. Resolved
     against the Feign inventory extracted from the same code root, so the
     target service + path + verb come from the contract (reliable → high
     confidence).

  2. Raw HTTP clients — RestTemplate (`getForObject` / `postForEntity` /
     `exchange` / ...) and WebClient (`.get().uri("...")`). The URL literal
     is parsed into host + path; the host is later mapped to a service by
     the cross-link computer.

All best-effort: a file that fails to read is skipped+logged, never fatal.
Non-Java roots yield nothing (patterns are Java-specific).

Limitations (intentional, documented — mirror feign.py's honesty):
  - Feign detection is substring/regex on the client short-name + method
    (same heuristic as ai/cross_service.py). Misses reflection/dynamic use.
  - Raw-HTTP URLs built by concatenation or held in a variable → "unresolved"
    (host/path left blank) rather than guessed.
  - WebClient only the single-line `.verb().uri("literal")` fluent form.
  - OkHttp / java.net.http.HttpClient are not covered (rare in this stack).
"""
from __future__ import annotations

import logging
import re
from pathlib import Path
from urllib.parse import urlparse

from .base import ExtractedFeignInterface, ExtractedOutboundCall
from .spring import _is_test_path

logger = logging.getLogger(__name__)

# RestTemplate methods whose HTTP verb is unambiguous from the name alone.
_RT_VERB_BY_METHOD: dict[str, str] = {
    "getForObject": "GET",
    "getForEntity": "GET",
    "postForObject": "POST",
    "postForEntity": "POST",
    "postForLocation": "POST",
    "patchForObject": "PATCH",
}
# Methods that also exist on Map/List/etc — only trust them when the receiver
# name looks like a RestTemplate ("restTemplate", "restTpl", ...).
_RT_AMBIGUOUS: dict[str, str | None] = {
    "put": "PUT",
    "delete": "DELETE",
    "exchange": None,   # verb read from HttpMethod.X argument
    "execute": None,
}

_RE_RESTTEMPLATE = re.compile(
    r"(\w+)\.("
    + "|".join([*_RT_VERB_BY_METHOD, *_RT_AMBIGUOUS])
    + r")\s*\(\s*([^,;)]+)",
)
_RE_HTTP_METHOD_ARG = re.compile(r"HttpMethod\.(\w+)")

# WebClient fluent form: `.get().uri("/path")` (single line).
_RE_WEBCLIENT = re.compile(
    r"\.(get|post|put|delete|patch)\s*\(\s*\)\s*\.uri\s*\(\s*\"([^\"]*)\"",
)

# Enclosing method name (best-effort): last `returnType name(...) {` before pos.
_RE_METHOD_DECL = re.compile(
    r"(?:public|private|protected)\s+[\w<>,.\[\]\s]+?\s+(\w+)\s*\([^;{]*\)\s*\{",
)


class OutboundCallExtractor:
    """Extracts outbound HTTP call sites from a Java code root.

    Needs the Feign inventory (from FeignExtractor) to recognise Feign
    invocations, so it is driven explicitly by the scan orchestrator rather
    than through the (lang, framework) extractor registry.
    """

    def extract(
        self,
        code_root: Path,
        feign_interfaces: list[ExtractedFeignInterface],
    ) -> list[ExtractedOutboundCall]:
        feign_index = _build_feign_index(feign_interfaces)

        seen: set[tuple] = set()
        results: list[ExtractedOutboundCall] = []
        for java_file in code_root.rglob("*.java"):
            if _is_test_path(java_file):
                continue
            try:
                text = java_file.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                logger.warning("outbound extractor: skip %s: %s", java_file, exc)
                continue
            relative = (
                java_file.relative_to(code_root)
                if java_file.is_relative_to(code_root)
                else java_file
            )
            rel = str(relative)
            for call in self._scan_file(text, rel, feign_index):
                key = (
                    call.kind, call.target_host, call.target_path,
                    call.http_method, call.file_path, call.line_number,
                )
                if key in seen:
                    continue
                seen.add(key)
                results.append(call)
        return results

    def _scan_file(
        self,
        text: str,
        rel: str,
        feign_index: dict[str, list[_FeignCall]],
    ) -> list[ExtractedOutboundCall]:
        calls: list[ExtractedOutboundCall] = []
        calls.extend(self._scan_feign(text, rel, feign_index))
        calls.extend(self._scan_resttemplate(text, rel))
        calls.extend(self._scan_webclient(text, rel))
        return calls

    def _scan_feign(
        self, text: str, rel: str, feign_index: dict[str, list[_FeignCall]],
    ) -> list[ExtractedOutboundCall]:
        out: list[ExtractedOutboundCall] = []
        for token, fcalls in feign_index.items():
            for m in re.finditer(rf"\b{re.escape(token)}\.(\w+)\s*\(", text):
                method_name = m.group(1)
                for fc in fcalls:
                    if fc.handler_method != method_name:
                        continue
                    line = text.count("\n", 0, m.start()) + 1
                    out.append(ExtractedOutboundCall(
                        kind="feign",
                        target_host=fc.target_service,
                        target_path=fc.path,
                        http_method=fc.http_method,
                        # carry the @FeignClient url (${service.url.X}) so the
                        # cross-link computer can mine the real target id when
                        # value/name doesn't match a service (see cross_link.py).
                        raw_url=fc.base_url,
                        resolution="literal",
                        confidence="high",
                        file_path=rel,
                        line_number=line,
                        caller_method=_enclosing_method(text, m.start()),
                    ))
        return out

    def _scan_resttemplate(self, text: str, rel: str) -> list[ExtractedOutboundCall]:
        out: list[ExtractedOutboundCall] = []
        for m in _RE_RESTTEMPLATE.finditer(text):
            receiver, method, first_arg = m.group(1), m.group(2), m.group(3)
            if method in _RT_AMBIGUOUS and "resttemplate" not in receiver.lower():
                # `put`/`delete`/`exchange`/`execute` also exist on
                # redisTemplate / mongoTemplate / jdbcTemplate / Map / List —
                # only trust them on a RestTemplate-named receiver.
                continue
            verb = _RT_VERB_BY_METHOD.get(method) or _RT_AMBIGUOUS.get(method)
            if verb is None:  # exchange/execute — read HttpMethod.X from the args
                window = text[m.start():m.start() + 400]
                hm = _RE_HTTP_METHOD_ARG.search(window)
                verb = hm.group(1).upper() if hm else None
            literal = _literal_content(first_arg.strip())
            if literal is None:
                # URL is a variable / constant / concatenation — record the
                # call site (topology gap visible) but with no resolved target.
                host, path, resolution = None, None, "unresolved"
                if verb is None:
                    continue
            else:
                host, path, resolution = _split_host_path(literal)
            out.append(ExtractedOutboundCall(
                kind="resttemplate",
                target_host=host,
                target_path=path,
                http_method=verb,
                raw_url=literal or first_arg.strip(),
                resolution=resolution,
                confidence="medium",
                file_path=rel,
                line_number=text.count("\n", 0, m.start()) + 1,
                caller_method=_enclosing_method(text, m.start()),
            ))
        return out

    def _scan_webclient(self, text: str, rel: str) -> list[ExtractedOutboundCall]:
        out: list[ExtractedOutboundCall] = []
        for m in _RE_WEBCLIENT.finditer(text):
            verb = m.group(1).upper()
            host, path, resolution = _split_host_path(m.group(2).strip())
            out.append(ExtractedOutboundCall(
                kind="webclient",
                target_host=host,
                target_path=path,
                http_method=verb,
                raw_url=m.group(2),
                resolution=resolution,
                confidence="medium",
                file_path=rel,
                line_number=text.count("\n", 0, m.start()) + 1,
                caller_method=_enclosing_method(text, m.start()),
            ))
        return out


# ── Feign inventory index ─────────────────────────────────────────────


class _FeignCall:
    """One callable Feign method, keyed later by receiver token."""

    __slots__ = ("target_service", "path", "http_method", "handler_method", "base_url")

    def __init__(
        self, target_service: str | None, path: str,
        http_method: str, handler_method: str, base_url: str | None,
    ) -> None:
        self.target_service = target_service
        self.path = path
        self.http_method = http_method
        self.handler_method = handler_method
        self.base_url = base_url


def _build_feign_index(
    feign_interfaces: list[ExtractedFeignInterface],
) -> dict[str, list[_FeignCall]]:
    """token (ClassName / varName) → [_FeignCall].

    A Feign client `com.x.TenantClient` is invoked as either `TenantClient.`
    (static-ish) or the conventional `tenantClient.` variable. We index both
    so a call site matches regardless of the local variable name convention.
    """
    index: dict[str, list[_FeignCall]] = {}
    for fi in feign_interfaces:
        short = fi.interface_fqn.rsplit(".", 1)[-1] if fi.interface_fqn else ""
        if not short:
            continue
        var = short[0].lower() + short[1:]
        calls = [
            _FeignCall(
                target_service=fi.target_service,
                path=mth.path,
                http_method=mth.http_method,
                handler_method=mth.handler_method,
                base_url=fi.base_url,
            )
            for mth in fi.methods
        ]
        if not calls:
            continue
        for token in (short, var):
            index.setdefault(token, []).extend(calls)
    return index


# ── URL parsing helpers ───────────────────────────────────────────────


def _literal_content(arg: str) -> str | None:
    """Return the string-literal content if `arg` is a quoted literal, else
    None (variable / constant / concatenation)."""
    if len(arg) >= 2 and arg[0] == '"' and arg.endswith('"'):
        return arg[1:-1]
    return None


def _split_host_path(url: str) -> tuple[str | None, str | None, str]:
    """Parse a URL literal (already unquoted) → (host, path, resolution).

    - `http://authz-svc/api/x`  → ("authz-svc", "/api/x", "literal")
    - `${service.url.tap}/tenant` → (None, "/tenant", "variable")
    - `/tenant/enable/list`      → (None, "/tenant/enable/list", "literal")
    - anything else              → (None, None, "unresolved")
    """
    resolution = "variable" if "${" in url else "literal"

    # Leading `${...}` base placeholder — keep only the path suffix.
    placeholder = re.match(r"^\$\{[^}]*\}(.*)$", url)
    if placeholder:
        rest = placeholder.group(1)
        return None, rest or "/", "variable"

    if url.startswith(("http://", "https://")):
        try:
            parsed = urlparse(url)
            host = parsed.hostname
            path = parsed.path or "/"
        except ValueError:
            return None, None, "unresolved"
        return host, path, resolution

    if url.startswith("/"):
        return None, url, resolution

    return None, None, "unresolved"


def _enclosing_method(text: str, pos: int) -> str | None:
    """Best-effort: name of the method declaration enclosing `pos`."""
    last: str | None = None
    for m in _RE_METHOD_DECL.finditer(text, 0, pos):
        last = m.group(1)
    return last
