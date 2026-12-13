"""FastAPI application and AWS Lambda entry point."""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from mangum import Mangum

from app.api.routes import router as detection_router
from app.config import settings

app = FastAPI(title="CyberSentinel", version="0.1.0")
if settings.cors_allowed_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.cors_allowed_origins),
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Accept", "Content-Type"],
        max_age=600,
    )
app.include_router(detection_router)


@app.get("/health", tags=["system"])
def health() -> dict[str, str]:
    """Report whether the API process is healthy."""
    return {"status": "ok", "service": "cybersentinel"}


handler = Mangum(app)
