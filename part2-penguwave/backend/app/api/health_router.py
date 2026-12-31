from fastapi import APIRouter

router = APIRouter(prefix="/api", tags=["health"])


@router.get("/health")
def health() -> dict[str, str]:
    """Liveness for the container healthcheck: no auth and no database session."""
    return {"status": "ok"}
