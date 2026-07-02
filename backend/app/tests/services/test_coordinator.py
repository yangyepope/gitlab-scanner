"""Tests for ScanCoordinator behavior: dedup, supersession, main-branch protection."""
import asyncio

import pytest

from app.models import ChangeEvent, ScanStatus, Service, ServiceChange
from app.services.coordinator import ScanCoordinator


async def test_same_service_branch_new_event_supersedes_old(
    make_service_change, tracking_scanner
) -> None:
    scanner = tracking_scanner(duration=0.3)
    coord = ScanCoordinator(scanner)

    await coord.submit(make_service_change(ref="feature/x", sha="aaa"))
    await asyncio.sleep(0.05)
    await coord.submit(make_service_change(ref="feature/x", sha="bbb"))
    await coord.wait_all()

    assert [sc.event.after_sha for sc in scanner.completed] == ["bbb"]
    statuses = [t.status for t in coord.get_history()]
    assert statuses == [ScanStatus.CANCELLED, ScanStatus.COMPLETED]


async def test_different_services_run_concurrently(
    make_service_change, tracking_scanner
) -> None:
    scanner = tracking_scanner(duration=0.2)
    coord = ScanCoordinator(scanner)

    await coord.submit(make_service_change(service_name="svc-a", sha="a"))
    await coord.submit(make_service_change(service_name="svc-b", sha="b"))
    await coord.wait_all()

    assert {sc.service.name for sc in scanner.completed} == {"svc-a", "svc-b"}


async def test_main_branch_push_is_never_cancelled(
    make_service_change, tracking_scanner
) -> None:
    scanner = tracking_scanner(duration=0.2)
    coord = ScanCoordinator(scanner)

    await coord.submit(make_service_change(ref="main", sha="aaa"))
    await asyncio.sleep(0.05)
    await coord.submit(make_service_change(ref="main", sha="bbb"))
    await coord.wait_all()

    assert {sc.event.after_sha for sc in scanner.completed} == {"aaa", "bbb"}
    assert all(t.status == ScanStatus.COMPLETED for t in coord.get_history())


async def test_same_service_same_sha_is_deduplicated(
    make_service_change, tracking_scanner
) -> None:
    scanner = tracking_scanner(duration=0.1)
    coord = ScanCoordinator(scanner)

    await coord.submit(make_service_change(sha="aaa", event_type="push"))
    task2 = await coord.submit(
        make_service_change(sha="aaa", event_type="merge_request", mr_iid=42)
    )
    await coord.wait_all()

    assert task2.status == ScanStatus.DEDUPED
    assert len(scanner.completed) == 1


async def test_monorepo_same_sha_different_services_both_scan(
    tracking_scanner,
) -> None:
    """Same after_sha, different service.name → dedup keys differ → both scan."""
    scanner = tracking_scanner(duration=0.1)
    coord = ScanCoordinator(scanner)

    monorepo = "http://gitlab.example/grp/mono.git"
    svc_a = Service(name="svc-a", repo_url=monorepo, path_in_repo="services/a")
    svc_b = Service(name="svc-b", repo_url=monorepo, path_in_repo="services/b")

    event = ChangeEvent(
        event_type="push", project_id=1, repo_url=monorepo,
        ref="main", after_sha="aaa", actor="t",
        changed_files=["services/a/A.java", "services/b/B.java"],
    )
    sc_a = ServiceChange(service=svc_a, scoped_files=["services/a/A.java"], event=event)
    sc_b = ServiceChange(service=svc_b, scoped_files=["services/b/B.java"], event=event)

    await coord.submit(sc_a)
    await coord.submit(sc_b)
    await coord.wait_all()

    assert {sc.service.name for sc in scanner.completed} == {"svc-a", "svc-b"}


async def test_same_mr_supersedes_on_update(
    make_service_change, tracking_scanner
) -> None:
    scanner = tracking_scanner(duration=0.3)
    coord = ScanCoordinator(scanner)

    await coord.submit(
        make_service_change(sha="aaa", event_type="merge_request", mr_iid=42)
    )
    await asyncio.sleep(0.05)
    await coord.submit(
        make_service_change(sha="bbb", event_type="merge_request", mr_iid=42)
    )
    await coord.wait_all()

    assert [sc.event.after_sha for sc in scanner.completed] == ["bbb"]
    statuses = [t.status for t in coord.get_history()]
    assert statuses == [ScanStatus.CANCELLED, ScanStatus.COMPLETED]


async def test_failed_scan_recorded_with_error(make_service_change) -> None:
    async def failing(sc: ServiceChange) -> None:
        raise RuntimeError("boom")

    coord = ScanCoordinator(failing)
    await coord.submit(make_service_change(sha="aaa"))
    await coord.wait_all()

    history = coord.get_history()
    assert len(history) == 1
    assert history[0].status == ScanStatus.FAILED
    assert "boom" in (history[0].error or "")
