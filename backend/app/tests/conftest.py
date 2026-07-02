"""Shared test fixtures."""
import asyncio

import pytest

from app.models import ChangeEvent, Service, ServiceChange


@pytest.fixture
def make_service():
    def _make(name: str = "sts", repo: str = "http://gitlab.example/grp/sts.git") -> Service:
        return Service(name=name, repo_url=repo)
    return _make


@pytest.fixture
def make_service_change(make_service):
    def _make(
        *,
        service: Service | None = None,
        service_name: str = "sts",
        ref: str = "feature/x",
        sha: str = "aaa",
        mr_iid: int | None = None,
        event_type: str = "push",
        files: list[str] | None = None,
    ) -> ServiceChange:
        svc = service or make_service(name=service_name)
        files = files or ["src/X.java"]
        return ServiceChange(
            service=svc,
            scoped_files=files,
            event=ChangeEvent(
                event_type=event_type,
                project_id=1,
                repo_url=svc.repo_url,
                ref=ref,
                after_sha=sha,
                mr_iid=mr_iid,
                actor="tester",
                changed_files=files,
            ),
        )
    return _make


@pytest.fixture
def tracking_scanner():
    """Factory: creates a scanner stub that sleeps and tracks invocations."""
    def _make(duration: float = 0.3):
        class _Scanner:
            def __init__(self) -> None:
                self.duration = duration
                self.started: list[ServiceChange] = []
                self.completed: list[ServiceChange] = []

            async def __call__(self, sc: ServiceChange) -> None:
                self.started.append(sc)
                try:
                    await asyncio.sleep(self.duration)
                    self.completed.append(sc)
                except asyncio.CancelledError:
                    raise

        return _Scanner()
    return _make
