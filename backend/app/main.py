"""FastAPI application factory and entrypoint."""

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.router import api_router
from app.api.routes import health as health_routes
from app.core.config import get_settings
from app.core.exceptions import register_exception_handlers
from app.core.logging import configure_logging, get_logger
from app.db.session import init_db


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize database schema and log startup/shutdown events."""
    logger = get_logger(__name__)
    logger.info("Initializing CyberRecall AI database schema...")
    init_db()
    logger.info("CyberRecall AI backend startup complete.")
    yield
    logger.info("CyberRecall AI backend shutting down.")


def create_application() -> FastAPI:
    """Build and configure the FastAPI application instance."""
    settings = get_settings()
    configure_logging(settings.log_level)

    application = FastAPI(
        title=settings.app_name,
        description=(
            "CyberRecall AI incident response backend API with SQLite/SQLAlchemy "
            "persistence and Hindsight-ready investigation architecture."
        ),
        version="0.1.0",
        debug=settings.debug,
        lifespan=lifespan,
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_origin_regex=settings.effective_cors_origin_regex,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    register_exception_handlers(application)
    application.include_router(health_routes.router)
    application.include_router(api_router)
    return application


app = create_application()
