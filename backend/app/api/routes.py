"""Versioned HTTP routes for detection operations."""

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.detection import detection_engine
from app.models.requests import DetectionRequest
from app.models.responses import DetectionResponse

router = APIRouter(prefix="/api/v1", tags=["detection"])


def require_json_content_type(request: Request) -> None:
    media_type = request.headers.get("content-type", "").split(";", maxsplit=1)[0]
    if media_type.strip().casefold() != "application/json":
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="Content-Type must be application/json.",
        )


@router.post(
    "/analyze",
    response_model=DetectionResponse,
    dependencies=[Depends(require_json_content_type)],
)
def analyze(request: DetectionRequest) -> DetectionResponse:
    """Analyze submitted content with the shared detection engine."""
    return detection_engine.analyze(request)
