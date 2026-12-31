"""Run the API with safe server settings: `python -m app`."""

import uvicorn

from app.config import Settings


def server_options(settings: Settings) -> dict:
    trusted_proxy = settings.forwarded_allow_ips
    return {
        "host": settings.host,
        "port": settings.port,
        # uvicorn trusts X-Forwarded-For from localhost by default; the Vite dev proxy runs on
        # localhost and passes the header through, so any browser could pick its own client IP.
        "proxy_headers": trusted_proxy is not None,
        "forwarded_allow_ips": trusted_proxy,
        "server_header": False,
    }


if __name__ == "__main__":
    uvicorn.run("app.main:create_app", factory=True, **server_options(Settings()))
