"""Tripwire — the engine catalog must describe every registered engine.

DISC-004: `GET /admin/engines` is derived from the declarative catalog. If
someone adds a new engine to `RealScanner._build_default_engines` but forgets
a catalog entry, the console would silently miss it. This test builds the real
roster (dual-pass ON, so ai_opus is included) and asserts each engine's
`engine_name` has a matching catalog entry — turning that omission red.
"""
from __future__ import annotations

from app.core.config import settings
from app.services.engines.catalog import ENGINE_CATALOG, build_engine_catalog
from app.services.scan import RealScanner


def test_engine_catalog_matches_roster(monkeypatch):
    monkeypatch.setattr(settings, "AI_ENGINE_DUAL_PASS", True)
    # Dummy factory — _build_default_engines only stores it, no DB access here.
    engines, _reviewer = RealScanner._build_default_engines(lambda: None)
    roster = {getattr(e, "engine_name", type(e).__name__) for e in engines}
    catalog_names = {m.name for m in ENGINE_CATALOG}

    missing = roster - catalog_names
    assert not missing, f"engines registered but absent from catalog: {missing}"


def test_engine_catalog_shape_and_health():
    items = build_engine_catalog()
    names = {i["name"] for i in items}
    # Every declared engine surfaces.
    assert names == {m.name for m in ENGINE_CATALOG}
    for it in items:
        assert set(it) == {
            "name", "display", "kind", "enabled",
            "binary_present", "optional", "config_keys",
        }
        assert isinstance(it["binary_present"], bool)
        assert isinstance(it["enabled"], bool)
        assert it["kind"] in {"sast", "cve", "secrets", "dataflow", "ai"}


def test_ai_opus_enabled_tracks_dual_pass(monkeypatch):
    monkeypatch.setattr(settings, "AI_ENGINE_DUAL_PASS", False)
    opus = {i["name"]: i for i in build_engine_catalog()}["ai_opus"]
    assert opus["enabled"] is False

    monkeypatch.setattr(settings, "AI_ENGINE_DUAL_PASS", True)
    opus = {i["name"]: i for i in build_engine_catalog()}["ai_opus"]
    assert opus["enabled"] is True
