from pathlib import Path

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """All runtime configuration, read from environment variables prefixed with PENGUWAVE_."""

    # env_ignore_empty: an empty variable (docker compose passes "" for an unset one) means "not set".
    model_config = SettingsConfigDict(env_prefix="PENGUWAVE_", env_file=".env", extra="ignore", env_ignore_empty=True)

    database_url: str = f"sqlite:///{BACKEND_DIR / 'penguwave.db'}"
    events_file: Path = BACKEND_DIR.parent / "data" / "mock_events.json"

    session_cookie_name: str = "pw_session"
    session_idle_minutes: int = 30
    session_absolute_hours: int = 8
    # Must be true behind HTTPS (production). Local dev over plain http sets it to false.
    cookie_secure: bool = True

    # Origins allowed to send state-changing requests (CSRF defence). The Vite dev server proxies
    # /api, so the browser's Origin is the frontend's.
    allowed_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173"]

    # Largest accepted request body. The biggest legitimate one (create user) is well under 1 KB.
    max_body_bytes: int = 16_384

    login_max_attempts: int = 5
    # Device cookies (OWASP): a browser that logged in to an account before keeps its own login
    # limit, so strangers exhausting the per-account limit can't lock the owner out. The secret
    # signs them; unset = random per process, so a restart only makes browsers "new" again.
    device_cookie_name: str = "pw_device"
    device_cookie_days: int = 90
    device_cookie_secret: SecretStr | None = None
    # Oldest sessions are ended beyond this many per user, so logins can't pile up rows forever.
    max_sessions_per_user: int = 10
    login_window_seconds: int = 300

    # Demo users (admin/analyst/viewer matching mock_events.json) on an empty database. Off by
    # default: a production database must never get a known demo admin. .env.example turns it on.
    seed_demo_users: bool = False
    # Optional seed passwords (12+ characters); generated and printed once when unset.
    seed_admin_password: SecretStr | None = None
    seed_analyst_password: SecretStr | None = None
    seed_viewer_password: SecretStr | None = None

    # Interactive OpenAPI docs at /docs. Off by default: they advertise the API surface.
    enable_docs: bool = False

    host: str = "127.0.0.1"
    port: int = 3001
    # IPs of the reverse proxy allowed to set X-Forwarded-For (e.g. "10.0.0.5"). Unset = the header
    # is ignored, so a client can't fake its IP to dodge the per-IP login limit or forge audit logs.
    forwarded_allow_ips: str | None = None
