"""Tests for the LLM interface extraction gap-fill."""
from __future__ import annotations

from pathlib import Path

import pytest

from app.services.extractors.base import ExtractedInterface
from app.services.extractors.llm_gapfill import (
    LLMInterfaceGapFiller,
    merge_interfaces,
    select_candidate_files,
)


def _write(root: Path, rel: str, content: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content)


# ── candidate selection ───────────────────────────────────────────────


def test_candidate_skips_fully_covered_controller(tmp_path: Path) -> None:
    _write(tmp_path, "A.java", "@RestController class A { @GetMapping(\"/x\") void x(){} }")
    regex = [ExtractedInterface(http_method="GET", path="/x", file_path="A.java")]
    cands = select_candidate_files(tmp_path, regex_interfaces=regex, max_files=40)
    assert cands == []   # regex already covered A.java


def test_candidate_picks_zero_mapping_controller(tmp_path: Path) -> None:
    # Controller annotation but regex found nothing (e.g. inherited mappings).
    _write(tmp_path, "B.java", "@RestController class B extends BaseController { }")
    cands = select_candidate_files(tmp_path, regex_interfaces=[], max_files=40)
    assert len(cands) == 1
    assert cands[0].name == "B.java"


def test_candidate_picks_router_file(tmp_path: Path) -> None:
    _write(tmp_path, "Router.java",
           "class R { RouterFunction<ServerResponse> routes() { return route(...); } }")
    # Even though regex covers nothing, router signature flags it.
    cands = select_candidate_files(tmp_path, regex_interfaces=[], max_files=40)
    assert len(cands) == 1


def test_candidate_cap(tmp_path: Path) -> None:
    for i in range(5):
        _write(tmp_path, f"C{i}.java", "@RestController class C { }")
    cands = select_candidate_files(tmp_path, regex_interfaces=[], max_files=2)
    assert len(cands) == 2


# ── merge ──────────────────────────────────────────────────────────────


def test_merge_regex_wins_on_conflict() -> None:
    regex = [ExtractedInterface(http_method="GET", path="/x", handler_class="Real")]
    llm = [ExtractedInterface(http_method="GET", path="/x", handler_class="Hallucinated",
                              extraction_source="llm")]
    merged = merge_interfaces(regex, llm)
    assert len(merged) == 1
    assert merged[0].handler_class == "Real"   # regex kept


def test_merge_adds_missing() -> None:
    regex = [ExtractedInterface(http_method="GET", path="/x")]
    llm = [ExtractedInterface(http_method="POST", path="/y", extraction_source="llm")]
    merged = merge_interfaces(regex, llm)
    keys = {(i.http_method, i.path) for i in merged}
    assert keys == {("GET", "/x"), ("POST", "/y")}
    added = [i for i in merged if i.path == "/y"][0]
    assert added.extraction_source == "llm"


def test_merge_any_token_dedups() -> None:
    regex = [ExtractedInterface(http_method="ANY", path="/404")]
    llm = [ExtractedInterface(http_method="ANY", path="/404", extraction_source="llm")]
    merged = merge_interfaces(regex, llm)
    assert len(merged) == 1


# ── gapfill with stub client ───────────────────────────────────────────


class _StubResult:
    def __init__(self, text: str, failed: bool = False) -> None:
        self.text = text
        self.failed = failed
        self.failure_reason = "stub failure"


class _StubClient:
    def __init__(self, text: str, *, configured: bool = True, failed: bool = False) -> None:
        self._text = text
        self._configured = configured
        self._failed = failed

    def is_configured(self) -> bool:
        return self._configured

    async def complete(self, *, system: str, user: str, model=None):
        return _StubResult(self._text, failed=self._failed)


async def test_gapfill_parses_llm_endpoints(tmp_path: Path) -> None:
    _write(tmp_path, "B.java", "@RestController class B extends Base { }")
    client = _StubClient(
        '{"endpoints":[{"http_method":"get","path":"/inherited",'
        '"handler_class":"B","handler_method":"x","line_number":5}]}'
    )
    gf = LLMInterfaceGapFiller(client=client)
    out = await gf.gapfill(tmp_path, regex_interfaces=[])
    assert len(out) == 1
    assert out[0].http_method == "GET"
    assert out[0].path == "/inherited"
    assert out[0].extraction_source == "llm"


async def test_gapfill_unconfigured_returns_empty(tmp_path: Path) -> None:
    _write(tmp_path, "B.java", "@RestController class B { }")
    gf = LLMInterfaceGapFiller(client=_StubClient("", configured=False))
    assert await gf.gapfill(tmp_path, regex_interfaces=[]) == []


async def test_gapfill_failed_llm_returns_empty(tmp_path: Path) -> None:
    _write(tmp_path, "B.java", "@RestController class B extends Base { }")
    gf = LLMInterfaceGapFiller(client=_StubClient("", failed=True))
    assert await gf.gapfill(tmp_path, regex_interfaces=[]) == []


async def test_gapfill_no_candidates_returns_empty(tmp_path: Path) -> None:
    # Plain class, no controller/router signature → no candidates, no LLM call.
    _write(tmp_path, "Plain.java", "class Plain { void foo(){} }")
    gf = LLMInterfaceGapFiller(client=_StubClient('{"endpoints":[]}'))
    assert await gf.gapfill(tmp_path, regex_interfaces=[]) == []
