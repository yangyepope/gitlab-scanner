"""Tests for InterfaceScope assembly — ADR-0015 §4."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pytest

from app.db.models import ServiceInterfaceRow
from app.services.engines.ai import (
    InterfaceScope,
    ReachableMethod,
    StubCallGraphProvider,
    assemble_code_bundle,
    build_scope,
)


def _make_interface(file_path: str | None = "src/X.java", **overrides) -> ServiceInterfaceRow:
    defaults = dict(
        service_name="demo",
        http_method="POST",
        path="/api/x",
        handler="com.x.X.do",
        file_path=file_path,
        line_number=10,
        source="code",
        extracted_at=datetime.now(),
    )
    defaults.update(overrides)
    row = ServiceInterfaceRow(**defaults)
    row.id = 42  # for testing without DB
    return row


def write(root: Path, rel: str, content: str) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return p


# ── StubCallGraphProvider ───────────────────────────────────────────


async def test_stub_returns_whole_file(tmp_path: Path) -> None:
    write(tmp_path, "src/X.java", "line1\nline2\nline3\n")
    provider = StubCallGraphProvider()
    iface = _make_interface()

    reachable = await provider.reachable_from(code_root=tmp_path, interface=iface)

    [r] = reachable
    assert r.fqn == "com.x.X.do"
    assert r.file_path == "src/X.java"
    assert r.start_line == 1
    assert r.end_line == 3


async def test_stub_handles_missing_file(tmp_path: Path) -> None:
    provider = StubCallGraphProvider()
    iface = _make_interface(file_path="gone.java")
    assert await provider.reachable_from(code_root=tmp_path, interface=iface) == []


async def test_stub_handles_null_file_path(tmp_path: Path) -> None:
    provider = StubCallGraphProvider()
    iface = _make_interface(file_path=None)
    assert await provider.reachable_from(code_root=tmp_path, interface=iface) == []


# ── assemble_code_bundle ────────────────────────────────────────────


def test_assemble_single_method(tmp_path: Path) -> None:
    write(tmp_path, "X.java", "public class X {\n  void foo() {}\n  void bar() {}\n}\n")
    reachable = [ReachableMethod(fqn="com.X.foo", file_path="X.java",
                                 start_line=1, end_line=4)]
    bundle, truncated = assemble_code_bundle(tmp_path, reachable)
    assert "com.X.foo" in bundle
    assert "X.java:1-4" in bundle
    assert "void foo()" in bundle
    assert truncated is False


def test_assemble_multiple_methods(tmp_path: Path) -> None:
    write(tmp_path, "A.java", "class A { void a() {} }\n")
    write(tmp_path, "B.java", "class B { void b() {} }\n")
    reachable = [
        ReachableMethod(fqn="A.a", file_path="A.java", start_line=1, end_line=1),
        ReachableMethod(fqn="B.b", file_path="B.java", start_line=1, end_line=1),
    ]
    bundle, truncated = assemble_code_bundle(tmp_path, reachable)
    assert "A.a" in bundle and "B.b" in bundle
    assert "void a()" in bundle and "void b()" in bundle
    assert truncated is False


def test_assemble_truncates_when_over_budget(tmp_path: Path) -> None:
    huge = "x" * 10_000
    write(tmp_path, "Huge.java", huge)
    reachable = [ReachableMethod(fqn="X.huge", file_path="Huge.java",
                                 start_line=1, end_line=1)]
    bundle, truncated = assemble_code_bundle(tmp_path, reachable, max_chars=500)
    assert truncated is True
    assert "[truncated]" in bundle
    assert len(bundle) <= 500


def test_assemble_drops_later_methods_when_first_already_near_budget(
    tmp_path: Path,
) -> None:
    write(tmp_path, "A.java", "x" * 800)
    write(tmp_path, "B.java", "y" * 800)
    reachable = [
        ReachableMethod(fqn="A", file_path="A.java", start_line=1, end_line=1),
        ReachableMethod(fqn="B", file_path="B.java", start_line=1, end_line=1),
    ]
    bundle, truncated = assemble_code_bundle(tmp_path, reachable, max_chars=1000)
    # A should be in there; B truncated away
    assert "A" in bundle
    assert truncated is True


def test_assemble_skips_unreadable_method(tmp_path: Path) -> None:
    """Missing file should be silently dropped."""
    write(tmp_path, "exists.java", "class E{}")
    reachable = [
        ReachableMethod(fqn="X", file_path="exists.java", start_line=1, end_line=1),
        ReachableMethod(fqn="Y", file_path="gone.java", start_line=1, end_line=1),
    ]
    bundle, truncated = assemble_code_bundle(tmp_path, reachable)
    assert "class E" in bundle
    # Y is silently dropped (debug log)
    assert truncated is False


def test_assemble_with_empty_reachable_list(tmp_path: Path) -> None:
    bundle, truncated = assemble_code_bundle(tmp_path, [])
    assert bundle == ""
    assert truncated is False


# ── build_scope (end-to-end with stub) ──────────────────────────────


async def test_build_scope_via_stub(tmp_path: Path) -> None:
    write(tmp_path, "src/Controller.java",
          "package x;\n@RestController\nclass C { @PostMapping void add(){} }\n")
    iface = _make_interface(file_path="src/Controller.java")

    scope = await build_scope(
        tmp_path, iface, provider=StubCallGraphProvider(),
    )

    assert scope.interface_id == 42
    assert scope.handler_fqn == "com.x.X.do"
    assert scope.http_method == "POST"
    assert scope.path == "/api/x"
    assert scope.file_path == "src/Controller.java"
    assert "@RestController" in scope.code_bundle
    assert scope.truncated is False


async def test_build_scope_handles_missing_file(tmp_path: Path) -> None:
    iface = _make_interface(file_path="ghost.java")
    scope = await build_scope(
        tmp_path, iface, provider=StubCallGraphProvider(),
    )
    assert scope.code_bundle == ""
    assert scope.reachable == []


async def test_scope_short_label() -> None:
    scope = InterfaceScope(
        interface_id=1,
        handler_fqn="com.x.X.do",
        http_method="GET",
        path="/api/x",
        file_path="X.java",
    )
    assert scope.short_label == "GET /api/x"


# ── FallbackCallGraphProvider ───────────────────────────────────────


class _CountingProvider:
    def __init__(self, returns: list):
        self._returns = returns
        self.calls = 0

    async def reachable_from(self, *, code_root, interface):
        self.calls += 1
        return list(self._returns)


async def test_fallback_uses_primary_when_non_empty() -> None:
    from app.services.engines.ai import FallbackCallGraphProvider
    primary = _CountingProvider([
        ReachableMethod(fqn="x", file_path="X.java", start_line=1, end_line=5),
    ])
    secondary = _CountingProvider([
        ReachableMethod(fqn="y", file_path="Y.java", start_line=1, end_line=5),
    ])
    provider = FallbackCallGraphProvider(primary=primary, secondary=secondary)

    iface = _make_interface()
    result = await provider.reachable_from(code_root=Path("/x"), interface=iface)
    assert [r.fqn for r in result] == ["x"]
    assert primary.calls == 1
    assert secondary.calls == 0   # primary worked, secondary not invoked


async def test_fallback_uses_secondary_when_primary_empty() -> None:
    from app.services.engines.ai import FallbackCallGraphProvider
    primary = _CountingProvider([])     # empty → fallback
    secondary = _CountingProvider([
        ReachableMethod(fqn="y", file_path="Y.java", start_line=1, end_line=5),
    ])
    provider = FallbackCallGraphProvider(primary=primary, secondary=secondary)

    iface = _make_interface()
    result = await provider.reachable_from(code_root=Path("/x"), interface=iface)
    assert [r.fqn for r in result] == ["y"]
    assert primary.calls == 1
    assert secondary.calls == 1


async def test_fallback_uses_secondary_when_primary_raises() -> None:
    from app.services.engines.ai import FallbackCallGraphProvider

    class _BoomProvider:
        async def reachable_from(self, *, code_root, interface):
            raise RuntimeError("CodeQL crashed")

    secondary = _CountingProvider([
        ReachableMethod(fqn="y", file_path="Y.java", start_line=1, end_line=5),
    ])
    provider = FallbackCallGraphProvider(primary=_BoomProvider(), secondary=secondary)
    iface = _make_interface()
    result = await provider.reachable_from(code_root=Path("/x"), interface=iface)
    # Primary's exception is caught, secondary kicks in
    assert [r.fqn for r in result] == ["y"]
    assert secondary.calls == 1


async def test_fallback_returns_empty_when_both_empty() -> None:
    from app.services.engines.ai import FallbackCallGraphProvider
    primary = _CountingProvider([])
    secondary = _CountingProvider([])
    provider = FallbackCallGraphProvider(primary=primary, secondary=secondary)
    iface = _make_interface()
    result = await provider.reachable_from(code_root=Path("/x"), interface=iface)
    assert result == []
    # Both consulted
    assert primary.calls == 1
    assert secondary.calls == 1


# ── LanguageAwareCallGraphProvider ────────────────────────────────────


async def test_language_aware_routes_java_to_java_provider() -> None:
    from app.services.engines.ai import LanguageAwareCallGraphProvider
    java_p = _CountingProvider([
        ReachableMethod(fqn="j", file_path="X.java", start_line=1, end_line=5),
    ])
    default_p = _CountingProvider([
        ReachableMethod(fqn="d", file_path="Y.py", start_line=1, end_line=5),
    ])
    provider = LanguageAwareCallGraphProvider(
        providers={"java": java_p}, default=default_p,
    )
    iface = _make_interface(file_path="src/Controller.java")
    result = await provider.reachable_from(code_root=Path("/x"), interface=iface)
    assert [r.fqn for r in result] == ["j"]
    assert java_p.calls == 1
    assert default_p.calls == 0


async def test_language_aware_routes_python_to_default() -> None:
    from app.services.engines.ai import LanguageAwareCallGraphProvider
    java_p = _CountingProvider([])
    default_p = _CountingProvider([
        ReachableMethod(fqn="d", file_path="Y.py", start_line=1, end_line=5),
    ])
    provider = LanguageAwareCallGraphProvider(
        providers={"java": java_p}, default=default_p,
    )
    iface = _make_interface(file_path="api/users.py")
    result = await provider.reachable_from(code_root=Path("/x"), interface=iface)
    assert [r.fqn for r in result] == ["d"]
    assert java_p.calls == 0
    assert default_p.calls == 1


async def test_language_aware_handles_missing_file_path() -> None:
    from app.services.engines.ai import LanguageAwareCallGraphProvider
    java_p = _CountingProvider([])
    default_p = _CountingProvider([
        ReachableMethod(fqn="d", file_path="X", start_line=1, end_line=5),
    ])
    provider = LanguageAwareCallGraphProvider(
        providers={"java": java_p}, default=default_p,
    )
    iface = _make_interface(file_path=None)
    result = await provider.reachable_from(code_root=Path("/x"), interface=iface)
    assert [r.fqn for r in result] == ["d"]
    assert default_p.calls == 1


async def test_language_aware_unknown_extension_uses_default() -> None:
    from app.services.engines.ai import LanguageAwareCallGraphProvider
    java_p = _CountingProvider([])
    default_p = _CountingProvider([
        ReachableMethod(fqn="d", file_path="X", start_line=1, end_line=5),
    ])
    provider = LanguageAwareCallGraphProvider(
        providers={"java": java_p}, default=default_p,
    )
    iface = _make_interface(file_path="weird.xyz")
    result = await provider.reachable_from(code_root=Path("/x"), interface=iface)
    assert [r.fqn for r in result] == ["d"]
    assert default_p.calls == 1


async def test_language_aware_kotlin_routes_to_java_provider() -> None:
    """Kotlin extensions map to 'kotlin' in our extension table; the
    production wiring aliases it to the Java provider since CodeQL
    bundles Kotlin under the Java DB."""
    from app.services.engines.ai import LanguageAwareCallGraphProvider
    java_p = _CountingProvider([
        ReachableMethod(fqn="k", file_path="X.kt", start_line=1, end_line=5),
    ])
    default_p = _CountingProvider([])
    provider = LanguageAwareCallGraphProvider(
        providers={"java": java_p, "kotlin": java_p}, default=default_p,
    )
    iface = _make_interface(file_path="src/X.kt")
    result = await provider.reachable_from(code_root=Path("/x"), interface=iface)
    assert [r.fqn for r in result] == ["k"]
    assert java_p.calls == 1


async def test_language_aware_register_replaces_provider() -> None:
    from app.services.engines.ai import LanguageAwareCallGraphProvider
    p1 = _CountingProvider([
        ReachableMethod(fqn="1", file_path="X.py", start_line=1, end_line=5),
    ])
    p2 = _CountingProvider([
        ReachableMethod(fqn="2", file_path="X.py", start_line=1, end_line=5),
    ])
    default_p = _CountingProvider([])
    provider = LanguageAwareCallGraphProvider(
        providers={"python": p1}, default=default_p,
    )
    provider.register("python", p2)
    iface = _make_interface(file_path="api.py")
    result = await provider.reachable_from(code_root=Path("/x"), interface=iface)
    assert [r.fqn for r in result] == ["2"]
    assert p1.calls == 0
    assert p2.calls == 1

