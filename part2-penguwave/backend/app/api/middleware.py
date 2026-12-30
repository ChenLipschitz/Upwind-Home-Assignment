from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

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
        if request.url.path.startswith(DOCS_PATHS):  # Swagger UI needs its scripts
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
