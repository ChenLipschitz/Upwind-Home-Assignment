from starlette.exceptions import HTTPException
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

DOCS_PATHS = ("/docs", "/openapi.json")


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """The API only returns JSON: forbid rendering, framing, sniffing and caching of responses."""

    HEADERS = {
        "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Cache-Control": "no-store",
    }

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        response = await call_next(request)
        headers = self.HEADERS
        if request.url.path in DOCS_PATHS:  # Swagger UI needs its scripts
            headers = {k: v for k, v in headers.items() if k != "Content-Security-Policy"}
        response.headers.update(headers)
        return response


class OriginCheckMiddleware(BaseHTTPMiddleware):
    """CSRF defence in depth, on top of the SameSite=Strict session cookie: a state-changing
    request sent by a browser must come from one of our own origins."""

    SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

    def __init__(self, app, allowed_origins: list[str]):
        super().__init__(app)
        self._allowed = set(allowed_origins)

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        if request.method not in self.SAFE_METHODS and not self._is_trusted(request):
            return JSONResponse({"error": "Cross-site request rejected"}, status_code=403)
        return await call_next(request)

    def _is_trusted(self, request: Request) -> bool:
        if request.headers.get("sec-fetch-site") == "cross-site":
            return False
        origin = request.headers.get("origin")
        # Browsers always send Origin on cross-origin POST/PATCH/DELETE; non-browser clients
        # (curl, tests) carry no ambient cookies to abuse, so a missing Origin is allowed.
        return origin is None or origin in self._allowed


class BodyTooLarge(HTTPException):
    # An HTTPException, so FastAPI's body parser passes it through as a 413 instead of a 400.
    def __init__(self) -> None:
        super().__init__(status_code=413, detail="Request body too large")


class BodySizeLimitMiddleware:
    """Rejects request bodies over `max_bytes` with 413 before they are read into memory, whether
    the client declares the size (Content-Length) or streams it (chunked)."""

    def __init__(self, app: ASGIApp, max_bytes: int):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        declared = dict(scope["headers"]).get(b"content-length")
        if declared is not None and (not declared.isdigit() or int(declared) > self.max_bytes):
            return await self._reject(scope, receive, send)

        received = 0

        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            received += len(message.get("body", b""))
            if received > self.max_bytes:
                raise BodyTooLarge()
            return message

        try:
            await self.app(scope, limited_receive, send)
        except BodyTooLarge:
            await self._reject(scope, receive, send)

    @staticmethod
    async def _reject(scope: Scope, receive: Receive, send: Send) -> None:
        response = JSONResponse({"error": "Request body too large"}, status_code=413)
        response.headers.update(SecurityHeadersMiddleware.HEADERS)
        await response(scope, receive, send)
