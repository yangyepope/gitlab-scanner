"""Load ServiceGroupManifest from a YAML file."""
from pathlib import Path
from typing import Any

import yaml

from app.models import Service, ServiceGroup, ServiceType

from .manifest import ManifestValidationError, ServiceGroupManifest


class ManifestLoadError(Exception):
    """Raised when the YAML file cannot be loaded or parsed."""


def load_manifest(path: str | Path) -> ServiceGroupManifest:
    """Load a manifest YAML file and validate its layout.

    Raises:
        ManifestLoadError: file missing / unreadable / malformed YAML.
        ManifestValidationError: layout (path_in_repo conflicts etc.) invalid.
    """
    file_path = Path(path)
    if not file_path.exists():
        raise ManifestLoadError(f"manifest file not found: {file_path}")

    try:
        with open(file_path, encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}
    except yaml.YAMLError as exc:
        raise ManifestLoadError(f"YAML parse error in {file_path}: {exc}") from exc

    if not isinstance(raw, dict):
        raise ManifestLoadError(
            f"manifest root must be a dict, got {type(raw).__name__}"
        )

    groups_raw = raw.get("groups", [])
    if not isinstance(groups_raw, list):
        raise ManifestLoadError("'groups' must be a list")

    groups: list[ServiceGroup] = []
    for i, g in enumerate(groups_raw):
        if not isinstance(g, dict):
            raise ManifestLoadError(f"groups[{i}] must be a dict")
        try:
            groups.append(_parse_group(g))
        except (KeyError, ValueError, TypeError) as exc:
            raise ManifestLoadError(
                f"groups[{i}] ({g.get('name', '?')}): {exc}"
            ) from exc

    manifest = ServiceGroupManifest(groups=groups)
    manifest.validate_layout()
    return manifest


def _parse_group(raw: dict[str, Any]) -> ServiceGroup:
    if "name" not in raw:
        raise ManifestLoadError("group missing 'name'")
    services_raw = raw.get("services", [])
    if not isinstance(services_raw, list):
        raise ManifestLoadError(f"group '{raw['name']}' services must be a list")
    services = [_parse_service(s) for s in services_raw]
    return ServiceGroup(name=raw["name"], services=services)


def _parse_service(raw: dict[str, Any]) -> Service:
    if not isinstance(raw, dict):
        raise ManifestLoadError(f"service entry must be a dict, got {type(raw).__name__}")

    if "service_type" in raw and isinstance(raw["service_type"], str):
        raw = {**raw, "service_type": ServiceType(raw["service_type"])}

    return Service(**raw)
