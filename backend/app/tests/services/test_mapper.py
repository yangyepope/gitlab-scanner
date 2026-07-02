"""Tests for the service mapper covering all 3 layouts + edge cases."""
import pytest

from app.models import ChangeEvent, Service, ServiceGroup, ServiceType
from app.services.manifest import ManifestValidationError, ServiceGroupManifest
from app.services.mapper import ChangeEventNotEnrichedError, map_to_services


def _evt(
    *,
    repo: str = "http://gitlab.example/grp/x.git",
    files: list[str] | None = None,
    sha: str = "abc",
    event_type: str = "push",
) -> ChangeEvent:
    return ChangeEvent(
        event_type=event_type,
        project_id=1,
        repo_url=repo,
        ref="main",
        after_sha=sha,
        changed_files=files,
        actor="tester",
    )


# ── Layout 1: multi-repo ──────────────────────────────────────────────


def test_multirepo_all_files_go_to_the_single_service() -> None:
    manifest = ServiceGroupManifest(
        groups=[ServiceGroup(name="g", services=[
            Service(name="sts", repo_url="http://x.com/sts.git"),
            Service(name="authz", repo_url="http://x.com/authz.git"),
        ])]
    )
    event = _evt(repo="http://x.com/sts.git", files=["src/A.java", "src/B.java"])
    result = map_to_services(event, manifest)
    assert len(result) == 1
    assert result[0].service.name == "sts"
    assert result[0].scoped_files == ["src/A.java", "src/B.java"]


def test_multirepo_event_for_unknown_repo_returns_empty() -> None:
    manifest = ServiceGroupManifest(
        groups=[ServiceGroup(name="g", services=[
            Service(name="sts", repo_url="http://x.com/sts.git")
        ])]
    )
    assert map_to_services(_evt(repo="http://x.com/UNKNOWN.git", files=["a.java"]), manifest) == []


# ── Layout 2: monorepo ────────────────────────────────────────────────


def test_monorepo_files_split_across_services() -> None:
    manifest = ServiceGroupManifest(
        groups=[ServiceGroup(name="g", services=[
            Service(name="svc-a", repo_url="http://x.com/mono.git", path_in_repo="services/svc-a"),
            Service(name="svc-b", repo_url="http://x.com/mono.git", path_in_repo="services/svc-b"),
            Service(name="shared", repo_url="http://x.com/mono.git", path_in_repo="shared",
                    service_type=ServiceType.LIBRARY),
        ])]
    )
    event = _evt(
        repo="http://x.com/mono.git",
        files=[
            "services/svc-a/UserController.java",
            "services/svc-a/UserService.java",
            "services/svc-b/PaymentDao.java",
            "shared/Logger.java",
            "README.md",
            "docs/changelog.md",
        ],
    )
    by_svc = {sc.service.name: sc.scoped_files for sc in map_to_services(event, manifest)}
    assert by_svc == {
        "svc-a": ["services/svc-a/UserController.java", "services/svc-a/UserService.java"],
        "svc-b": ["services/svc-b/PaymentDao.java"],
        "shared": ["shared/Logger.java"],
    }


def test_monorepo_change_touching_only_one_service_returns_one_change() -> None:
    manifest = ServiceGroupManifest(
        groups=[ServiceGroup(name="g", services=[
            Service(name="a", repo_url="http://x/m.git", path_in_repo="services/a"),
            Service(name="b", repo_url="http://x/m.git", path_in_repo="services/b"),
        ])]
    )
    event = _evt(repo="http://x/m.git", files=["services/b/X.java"])
    result = map_to_services(event, manifest)
    assert len(result) == 1
    assert result[0].service.name == "b"


def test_monorepo_change_only_in_root_files_returns_empty() -> None:
    manifest = ServiceGroupManifest(
        groups=[ServiceGroup(name="g", services=[
            Service(name="a", repo_url="http://x/m.git", path_in_repo="services/a"),
        ])]
    )
    assert map_to_services(_evt(repo="http://x/m.git", files=["README.md"]), manifest) == []


# ── Layout 3: hybrid ──────────────────────────────────────────────────


def test_hybrid_layout() -> None:
    manifest = ServiceGroupManifest(
        groups=[ServiceGroup(name="g", services=[
            Service(name="m-a", repo_url="http://x/mono.git", path_in_repo="services/a"),
            Service(name="m-b", repo_url="http://x/mono.git", path_in_repo="services/b"),
            Service(name="standalone-c", repo_url="http://x/svc-c.git"),
        ])]
    )
    mono = map_to_services(_evt(repo="http://x/mono.git", files=["services/a/Foo.java"]), manifest)
    assert len(mono) == 1 and mono[0].service.name == "m-a"

    standalone = map_to_services(_evt(repo="http://x/svc-c.git", files=["src/Bar.java"]), manifest)
    assert len(standalone) == 1 and standalone[0].service.name == "standalone-c"


# ── Path-prefix correctness ───────────────────────────────────────────


def test_path_prefix_does_not_match_sibling_dirs() -> None:
    manifest = ServiceGroupManifest(
        groups=[ServiceGroup(name="g", services=[
            Service(name="a", repo_url="http://x/m.git", path_in_repo="services/svc-a"),
        ])]
    )
    event = _evt(
        repo="http://x/m.git",
        files=[
            "services/svc-a/Foo.java",
            "services/svc-aaa/Bar.java",
            "services_alt/svc-a/Baz.java",
        ],
    )
    result = map_to_services(event, manifest)
    assert len(result) == 1
    assert result[0].scoped_files == ["services/svc-a/Foo.java"]


# ── changed_files = None ──────────────────────────────────────────────


def test_mapping_unenriched_mr_event_raises() -> None:
    manifest = ServiceGroupManifest(
        groups=[ServiceGroup(name="g", services=[
            Service(name="x", repo_url="http://x/m.git")
        ])]
    )
    event = _evt(repo="http://x/m.git", files=None, event_type="merge_request")
    with pytest.raises(ChangeEventNotEnrichedError):
        map_to_services(event, manifest)


# ── Manifest layout validation ────────────────────────────────────────


def test_manifest_rejects_nested_paths_in_same_repo() -> None:
    bad = ServiceGroupManifest(
        groups=[ServiceGroup(name="g", services=[
            Service(name="parent", repo_url="http://x/m.git", path_in_repo="services"),
            Service(name="child", repo_url="http://x/m.git", path_in_repo="services/a"),
        ])]
    )
    with pytest.raises(ManifestValidationError):
        bad.validate_layout()


def test_manifest_rejects_root_plus_subdir_in_same_repo() -> None:
    bad = ServiceGroupManifest(
        groups=[ServiceGroup(name="g", services=[
            Service(name="root", repo_url="http://x/m.git", path_in_repo="."),
            Service(name="sub", repo_url="http://x/m.git", path_in_repo="services/a"),
        ])]
    )
    with pytest.raises(ManifestValidationError):
        bad.validate_layout()


def test_manifest_allows_sibling_subdirs() -> None:
    ok = ServiceGroupManifest(
        groups=[ServiceGroup(name="g", services=[
            Service(name="a", repo_url="http://x/m.git", path_in_repo="services/a"),
            Service(name="b", repo_url="http://x/m.git", path_in_repo="services/b"),
        ])]
    )
    ok.validate_layout()


def test_manifest_allows_different_repos_with_same_path() -> None:
    ok = ServiceGroupManifest(
        groups=[ServiceGroup(name="g", services=[
            Service(name="a", repo_url="http://x/a.git", path_in_repo="."),
            Service(name="b", repo_url="http://x/b.git", path_in_repo="."),
        ])]
    )
    ok.validate_layout()
