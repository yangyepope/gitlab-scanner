"""Health check endpoint."""
from fastapi import APIRouter

from app.api.deps import ManifestDep

router = APIRouter()


@router.get("/healthz")
async def healthz(manifest: ManifestDep) -> dict[str, str | int]:
    return {
        "status": "ok",
        "services_loaded": len(manifest.all_services()),
    }
