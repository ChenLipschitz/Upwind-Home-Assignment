from pathlib import Path

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """All runtime configuration, read from environment variables prefixed with PENGUWAVE_."""

    model_config = SettingsConfigDict(env_prefix="PENGUWAVE_", env_file=".env", extra="ignore")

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

    login_max_attempts: int = 5
    login_window_seconds: int = 300

    # Optional seed passwords; generated and printed once when unset.
    seed_admin_password: SecretStr | None = None
    seed_analyst_password: SecretStr | None = None
    seed_viewer_password: SecretStr | None = None

    # Interactive OpenAPI docs at /docs. Off by default: they advertise the API surface.
    enable_docs: bool = False
