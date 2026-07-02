"""Tests for YAML manifest loader."""
from pathlib import Path

import pytest

from app.models import ServiceType
from app.services.manifest import ManifestValidationError
from app.services.manifest_loader import ManifestLoadError, load_manifest


def _write(tmp_path: Path, content: str) -> Path:
    p = tmp_path / "manifest.yml"
    p.write_text(content, encoding="utf-8")
    return p


def test_load_minimal_manifest(tmp_path: Path) -> None:
    path = _write(tmp_path, """
groups:
  - name: my-group
    services:
      - name: sts
        repo_url: http://x.com/sts.git
""")
    manifest = load_manifest(path)
    assert len(manifest.groups) == 1
    assert manifest.groups[0].name == "my-group"
    assert manifest.groups[0].services[0].name == "sts"
    assert manifest.groups[0].services[0].ref == "main"
    assert manifest.groups[0].services[0].path_in_repo == "."
    assert manifest.groups[0].services[0].service_type == ServiceType.SERVICE


def test_load_full_manifest_with_monorepo(tmp_path: Path) -> None:
    path = _write(tmp_path, """
groups:
  - name: company
    services:
      - name: svc-a
        repo_url: http://x.com/mono.git
        path_in_repo: services/a
        language: java
        framework: spring-boot
        internal_url: http://svc-a-svc
      - name: svc-b
        repo_url: http://x.com/mono.git
        path_in_repo: services/b
        language: [go, javascript]
      - name: shared
        repo_url: http://x.com/mono.git
        path_in_repo: shared
        service_type: library
""")
    manifest = load_manifest(path)
    services = {s.name: s for s in manifest.all_services()}
    assert services["svc-a"].path_in_repo == "services/a"
    assert services["svc-a"].internal_url == "http://svc-a-svc"
    assert services["svc-b"].language == ["go", "javascript"]
    assert services["shared"].service_type == ServiceType.LIBRARY


def test_load_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(ManifestLoadError):
        load_manifest(tmp_path / "nope.yml")


def test_load_invalid_yaml_raises(tmp_path: Path) -> None:
    path = _write(tmp_path, "groups: [: invalid yaml")
    with pytest.raises(ManifestLoadError):
        load_manifest(path)


def test_load_validates_layout(tmp_path: Path) -> None:
    path = _write(tmp_path, """
groups:
  - name: g
    services:
      - name: parent
        repo_url: http://x.com/m.git
        path_in_repo: services
      - name: child
        repo_url: http://x.com/m.git
        path_in_repo: services/a
""")
    with pytest.raises(ManifestValidationError):
        load_manifest(path)


def test_load_example_manifest_succeeds() -> None:
    """The bundled examples/manifest.yml must load + validate cleanly."""
    # Find the repo root: backend/app/tests/services -> backend/app/tests -> backend/app
    # -> backend -> repo root
    project_root = Path(__file__).resolve().parents[4]
    example = project_root / "examples" / "manifest.yml"
    manifest = load_manifest(example)
    assert len(manifest.groups) == 1
    assert manifest.groups[0].name == "aigs-middleground"
    assert len(manifest.groups[0].services) == 11


def test_load_rejects_unknown_service_field(tmp_path: Path) -> None:
    """YAML typos like `path_in_rebo` should fail loud, not silently default."""
    path = _write(tmp_path, """
groups:
  - name: g
    services:
      - name: svc-a
        repo_url: http://x.com/a.git
        path_in_rebo: services/a   # typo: 'rebo' should be 'repo'
""")
    with pytest.raises(ManifestLoadError):
        load_manifest(path)
