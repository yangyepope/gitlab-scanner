"""Tests for L2 containment attribution.

Pure-function tests for `attribute()` + an integration test for
`build_interface_index()` against in-memory SQLite.
"""
from __future__ import annotations

from datetime import datetime

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db import Base, ServiceInterfaceRow, make_sqlite_engine
from app.services.findings import (
    FindingInput,
    attribute,
    attribute_all,
    build_interface_index,
)


@pytest_asyncio.fixture
async def session() -> AsyncSession:  # type: ignore[misc]
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    async with factory() as s:
        yield s
    await engine.dispose()


def _finding(file_path: str | None = "src/UserController.java",
             line_number: int | None = 50) -> FindingInput:
    return FindingInput(
        service_name="tap",
        engine="semgrep",
        rule_id="r",
        severity="HIGH",
        file_path=file_path,
        line_number=line_number,
    )


# ── pure attribute() ────────────────────────────────────────────────


def test_attribute_finding_in_first_handler() -> None:
    index = {"src/UserController.java": [(30, 100), (60, 101), (90, 102)]}
    f = _finding(line_number=50)
    assert attribute(f, index) == 100   # belongs to range [30, 60)


def test_attribute_finding_in_middle_handler() -> None:
    index = {"src/UserController.java": [(30, 100), (60, 101), (90, 102)]}
    f = _finding(line_number=75)
    assert attribute(f, index) == 101


def test_attribute_finding_at_exact_annotation_line() -> None:
    """Line == handler's line_number → counts as inside that handler."""
    index = {"src/UserController.java": [(30, 100), (60, 101)]}
    f = _finding(line_number=60)
    assert attribute(f, index) == 101


def test_attribute_finding_in_last_handler_with_no_upper() -> None:
    """Last handler's range extends to +∞."""
    index = {"src/UserController.java": [(30, 100), (60, 101)]}
    f = _finding(line_number=9999)
    assert attribute(f, index) == 101


def test_attribute_finding_before_first_handler_is_none() -> None:
    """Class header / imports / static fields → None."""
    index = {"src/UserController.java": [(30, 100), (60, 101)]}
    f = _finding(line_number=10)
    assert attribute(f, index) is None


def test_attribute_file_not_in_index_returns_none() -> None:
    """Shared util / service code → None (file has no interfaces)."""
    index = {"src/UserController.java": [(30, 100)]}
    f = _finding(file_path="src/util/StringUtil.java", line_number=50)
    assert attribute(f, index) is None


def test_attribute_none_line_returns_none() -> None:
    """CVE findings without line number → no containment possible."""
    index = {"pom.xml": [(1, 100)]}
    f = _finding(file_path="pom.xml", line_number=None)
    assert attribute(f, index) is None


def test_attribute_none_file_returns_none() -> None:
    index = {"src/X.java": [(1, 100)]}
    f = _finding(file_path=None, line_number=50)
    assert attribute(f, index) is None


def test_attribute_all_batch() -> None:
    index = {"X.java": [(10, 100), (50, 101)]}
    findings = [
        _finding(file_path="X.java", line_number=20),    # 100
        _finding(file_path="X.java", line_number=60),    # 101
        _finding(file_path="X.java", line_number=5),     # None (before first)
        _finding(file_path="other.java", line_number=20),  # None (file absent)
    ]
    out = attribute_all(findings, index)
    assert [r for _, r in out] == [100, 101, None, None]


# ── build_interface_index() against DB ──────────────────────────────


async def test_index_builds_from_db(session: AsyncSession) -> None:
    # Insert interfaces for two services, two files
    now = datetime.now()
    rows = [
        ServiceInterfaceRow(service_name="tap", http_method="GET",
                            path="/a", file_path="UserController.java",
                            line_number=30, source="code", extracted_at=now),
        ServiceInterfaceRow(service_name="tap", http_method="POST",
                            path="/b", file_path="UserController.java",
                            line_number=70, source="code", extracted_at=now),
        ServiceInterfaceRow(service_name="tap", http_method="GET",
                            path="/c", file_path="OtherController.java",
                            line_number=15, source="code", extracted_at=now),
        ServiceInterfaceRow(service_name="authz", http_method="GET",
                            path="/d", file_path="UserController.java",
                            line_number=99, source="code", extracted_at=now),
    ]
    session.add_all(rows)
    await session.commit()

    index = await build_interface_index(session, "tap")

    assert sorted(index.keys()) == ["OtherController.java", "UserController.java"]
    assert len(index["UserController.java"]) == 2
    # Sorted by line_number ascending
    lines = [t[0] for t in index["UserController.java"]]
    assert lines == [30, 70]
    # authz row is excluded — only tap appears
    all_ids = [iid for entries in index.values() for _, iid in entries]
    assert len(all_ids) == 3  # 2 for tap UserController + 1 for OtherController


async def test_index_skips_rows_missing_file_or_line(session: AsyncSession) -> None:
    now = datetime.now()
    rows = [
        ServiceInterfaceRow(service_name="tap", http_method="GET",
                            path="/a", file_path=None,
                            line_number=30, source="code", extracted_at=now),
        ServiceInterfaceRow(service_name="tap", http_method="GET",
                            path="/b", file_path="X.java",
                            line_number=None, source="code", extracted_at=now),
        ServiceInterfaceRow(service_name="tap", http_method="GET",
                            path="/c", file_path="Y.java",
                            line_number=10, source="code", extracted_at=now),
    ]
    session.add_all(rows)
    await session.commit()

    index = await build_interface_index(session, "tap")
    assert list(index.keys()) == ["Y.java"]
    assert index["Y.java"] == [(10, rows[2].id)]


async def test_index_empty_for_unknown_service(session: AsyncSession) -> None:
    index = await build_interface_index(session, "ghost")
    assert index == {}
