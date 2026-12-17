"""Custom exceptions and FastAPI global exception handlers."""

from fastapi import FastAPI, Request, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

from app.core.logging import get_logger

logger = get_logger(__name__)


class AppError(Exception):
    """Base application exception with HTTP status code and machine-readable code."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = status.HTTP_500_INTERNAL_SERVER_ERROR,
        code: str = "INTERNAL_ERROR",
        details: object | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code
        self.details = details


class ResourceNotFoundError(AppError):
    """Raised when a requested domain record does not exist."""

    def __init__(self, resource: str, resource_id: str) -> None:
        super().__init__(
            message=f"{resource} '{resource_id}' was not found.",
            status_code=status.HTTP_404_NOT_FOUND,
            code="NOT_FOUND",
            details={"resource": resource, "id": resource_id},
        )


class MemoryValidationError(AppError):
    """Raised when an unvalidated or incomplete investigation is submitted for memory retention."""

    def __init__(self, message: str, *, details: object | None = None) -> None:
        super().__init__(
            message=message,
            status_code=422,
            code="MEMORY_VALIDATION_ERROR",
            details=details,
        )


class MemoryServiceDisabledError(AppError):
    """Raised when Hindsight operations are requested while HINDSIGHT_ENABLED is false."""

    def __init__(self, message: str | None = None) -> None:
        super().__init__(
            message=message
            or "Hindsight persistent memory is disabled. Set HINDSIGHT_ENABLED=true and configure HINDSIGHT_API_URL.",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            code="HINDSIGHT_DISABLED",
        )


class MemoryServiceUnavailableError(AppError):
    """Raised when the Hindsight service cannot be reached or fails after retries."""

    def __init__(self, message: str, *, details: object | None = None) -> None:
        super().__init__(
            message=message,
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            code="HINDSIGHT_UNAVAILABLE",
            details=details,
        )


class LLMConfigurationError(AppError):
    """Raised when the AI investigation LLM provider or API key is missing or invalid."""

    def __init__(self, message: str, *, details: object | None = None) -> None:
        super().__init__(
            message=message,
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            code="LLM_NOT_CONFIGURED",
            details=details,
        )


class LLMProviderError(AppError):
    """Raised when the upstream LLM provider fails or returns invalid structured output."""

    def __init__(self, message: str, *, details: object | None = None) -> None:
        super().__init__(
            message=message,
            status_code=status.HTTP_502_BAD_GATEWAY,
            code="LLM_PROVIDER_ERROR",
            details=details,
        )


class LogParsingError(AppError):
    """Raised when uploaded security logs are empty or malformed beyond safe parsing."""

    def __init__(self, message: str, *, details: object | None = None) -> None:
        super().__init__(
            message=message,
            status_code=422,
            code="INVALID_LOG_INPUT",
            details=details,
        )


def _error_payload(code: str, message: str, details: object | None = None) -> dict:
    payload: dict = {"error": {"code": code, "message": message}}
    if details is not None:
        payload["error"]["details"] = details
    return payload


def register_exception_handlers(app: FastAPI) -> None:
    """Register structured JSON exception handlers on the FastAPI instance."""

    @app.exception_handler(AppError)
    async def handle_app_error(_request: Request, exc: AppError) -> JSONResponse:
        logger.warning("Application error [%s]: %s", exc.code, exc.message)
        return JSONResponse(
            status_code=exc.status_code,
            content=_error_payload(exc.code, exc.message, exc.details),
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        encoded_errors = jsonable_encoder(exc.errors())
        logger.warning("Request validation error: %s", encoded_errors)
        return JSONResponse(
            status_code=422,
            content=_error_payload(
                "VALIDATION_ERROR",
                "Request payload validation failed.",
                encoded_errors,
            ),
        )

    @app.exception_handler(SQLAlchemyError)
    async def handle_database_error(
        _request: Request, exc: SQLAlchemyError
    ) -> JSONResponse:
        logger.exception("Database operation failed: %s", exc)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content=_error_payload(
                "DATABASE_ERROR",
                "A database error occurred while processing the request.",
            ),
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(
        _request: Request, exc: Exception
    ) -> JSONResponse:
        logger.exception("Unhandled server exception: %s", exc)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content=_error_payload(
                "INTERNAL_SERVER_ERROR",
                "An unexpected internal error occurred.",
            ),
        )
