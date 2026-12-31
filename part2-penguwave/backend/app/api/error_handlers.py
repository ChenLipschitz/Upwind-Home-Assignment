import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException

from app.api.middleware import SecurityHeadersMiddleware
from app.domain.errors import AppError

logger = logging.getLogger("penguwave")


class ErrorHandlers:
    """Maps every failure to the contract's `{"error": "..."}` shape. Messages come from our own
    exceptions or are generic, so internals (stack traces, SQL, submitted values) never leak."""

    @classmethod
    def register(cls, app: FastAPI) -> None:
        app.add_exception_handler(AppError, cls._app_error)
        app.add_exception_handler(RequestValidationError, cls._validation_error)
        app.add_exception_handler(HTTPException, cls._http_error)
        app.add_exception_handler(Exception, cls._unexpected_error)

    @staticmethod
    def _json(status_code: int, message: str) -> JSONResponse:
        return JSONResponse({"error": message}, status_code=status_code)

    @classmethod
    async def _app_error(cls, _: Request, exc: AppError) -> JSONResponse:
        return cls._json(exc.status_code, exc.message)

    @classmethod
    async def _validation_error(cls, _: Request, exc: RequestValidationError) -> JSONResponse:
        # Field name + reason only; pydantic's error also carries the submitted value (maybe a password).
        first = exc.errors()[0]
        field = ".".join(str(part) for part in first["loc"] if part not in ("body", "query", "path"))
        reason = first["msg"]
        return cls._json(400, f"{field}: {reason}" if field else reason)

    @classmethod
    async def _http_error(cls, _: Request, exc: HTTPException) -> JSONResponse:
        response = cls._json(exc.status_code, str(exc.detail))
        # Keep the framework's headers, e.g. the "Allow: GET" a 405 must carry (RFC 9110 §15.5.6).
        response.headers.update(exc.headers or {})
        return response

    @classmethod
    async def _unexpected_error(cls, request: Request, exc: Exception) -> JSONResponse:
        # The engine hides SQL parameters, so this traceback carries no hashes, tokens or emails.
        # %r: the path is client-controlled, so it is logged quoted and escaped.
        logger.exception("Unhandled error on %s %r", request.method, request.url.path)
        response = cls._json(500, "Internal server error")
        # This handler runs outside the middleware stack, so add the security headers here.
        response.headers.update(SecurityHeadersMiddleware.HEADERS)
        return response
