from app.config import Settings
from app.database import Database
from app.repositories.event_repository import EventRepository, JsonEventRepository
from app.security.access_policy import AccessPolicy
from app.services.password_hasher import PasswordHasher
from app.services.rate_limiter import LoginRateLimiter


class Container:
    """The long-lived objects, built once per app. Request-scoped services are built from these
    plus the request's database session (see api/dependencies.py)."""

    def __init__(self, settings: Settings, events: EventRepository | None = None):
        self.settings = settings
        self.database = Database(settings.database_url)
        self.events = events or JsonEventRepository(settings.events_file)
        self.policy = AccessPolicy()
        self.hasher = PasswordHasher()
        self.limiter = LoginRateLimiter(settings.login_max_attempts, settings.login_window_seconds)
