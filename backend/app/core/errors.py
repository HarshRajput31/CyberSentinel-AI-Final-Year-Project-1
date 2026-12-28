"""Structured error handling — RFC 9457 problem+json responses.

All API errors share one shape so clients (and the dashboard) can handle them
uniformly. Unexpected exceptions become a safe 500 that never leaks internals.
"""

from __future__ import annotations

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.logging import get_logger, request_id_ctx

logger = get_logger("app.error")

PROBLEM_CONTENT_TYPE = "application/problem+json"


class AppError(Exception):
    """Base class for expected, typed application errors."""

    status_code: int = status.HTTP_400_BAD_REQUEST
    error_type: str = "about:blank"
    title: str = "Bad Request"

    def __init__(self, detail: str | None = None):
        self.detail = detail or self.title
        super().__init__(self.detail)


class AuthenticationError(AppError):
    status_code = status.HTTP_401_UNAUTHORIZED
    error_type = "https://cybersentinel.ai/errors/authentication"
    title = "Authentication failed"


class AuthorizationError(AppError):
    status_code = status.HTTP_403_FORBIDDEN
    error_type = "https://cybersentinel.ai/errors/authorization"
    title = "Not authorized"


class NotFoundError(AppError):
    status_code = status.HTTP_404_NOT_FOUND
    error_type = "https://cybersentinel.ai/errors/not-found"
    title = "Resource not found"


class ConflictError(AppError):
    status_code = status.HTTP_409_CONFLICT
    error_type = "https://cybersentinel.ai/errors/conflict"
    title = "Conflict"


class RateLimitError(AppError):
    status_code = status.HTTP_429_TOO_MANY_REQUESTS
    error_type = "https://cybersentinel.ai/errors/rate-limit"
    title = "Too many requests"


def _problem(
    *, status_code: int, title: str, detail: str, type_: str, instance: str, extra: dict | None = None
) -> JSONResponse:
    body: dict[str, object] = {
        "type": type_,
        "title": title,
        "status": status_code,
        "detail": detail,
        "instance": instance,
    }
    rid = request_id_ctx.get()
    if rid:
        body["request_id"] = rid
    if extra:
        body.update(extra)
    return JSONResponse(status_code=status_code, content=body, media_type=PROBLEM_CONTENT_TYPE)


def register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(AppError)
    async def _app_error(request: Request, exc: AppError) -> JSONResponse:
        return _problem(
            status_code=exc.status_code,
            title=exc.title,
            detail=exc.detail,
            type_=exc.error_type,
            instance=str(request.url.path),
        )

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        return _problem(
            status_code=exc.status_code,
            title=str(exc.detail) if exc.status_code < 500 else "Internal Server Error",
            detail=str(exc.detail),
            type_="about:blank",
            instance=str(request.url.path),
        )

    @app.exception_handler(RequestValidationError)
    async def _validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        return _problem(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            title="Validation error",
            detail="Request parameters failed validation.",
            type_="https://cybersentinel.ai/errors/validation",
            instance=str(request.url.path),
            extra={"errors": exc.errors()},
        )

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception) -> JSONResponse:
        # Never leak internals; log full detail server-side.
        logger.exception("unhandled_exception", extra={"path": str(request.url.path)})
        return _problem(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            title="Internal Server Error",
            detail="An unexpected error occurred.",
            type_="about:blank",
            instance=str(request.url.path),
        )
