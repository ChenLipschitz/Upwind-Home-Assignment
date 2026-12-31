import hashlib
import secrets
from datetime import UTC, datetime, timedelta

from app.config import Settings
from app.domain.errors import AuthenticationError, RateLimitedError, ValidationError
from app.domain.models import Session, User
from app.repositories.session_repository import SessionRepository
from app.repositories.user_repository import UserRepository
from app.security.device_cookie import DeviceCookies
from app.services.audit_log import AuditLog
from app.services.password_hasher import PasswordHasher
from app.services.rate_limiter import LoginRateLimiter

INVALID_CREDENTIALS = "Invalid email or password"
# Refresh last_seen_at at most this often, so ordinary reads don't each cost a DB write.
TOUCH_INTERVAL = timedelta(seconds=60)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class AuthService:
    def __init__(
        self,
        users: UserRepository,
        sessions: SessionRepository,
        hasher: PasswordHasher,
        limiter: LoginRateLimiter,
        device_cookies: DeviceCookies,
        audit: AuditLog,
        settings: Settings,
    ):
        self._users = users
        self._sessions = sessions
        self._hasher = hasher
        self._limiter = limiter
        self._device_cookies = device_cookies
        self._audit = audit
        self._idle = timedelta(minutes=settings.session_idle_minutes)
        self._absolute = timedelta(hours=settings.session_absolute_hours)
        self._max_sessions = settings.max_sessions_per_user

    def login(
        self,
        email: str,
        password: str,
        client_ip: str,
        previous_token: str | None = None,
        device_cookie: str | None = None,
    ) -> tuple[str, User, str]:
        """Returns (session token, user, new device cookie). Both are only ever sent to the client
        as HttpOnly cookies."""
        email = email.lower()
        self._audit.record("login", actor=email, ip=client_ip)
        device = self._device_cookies.device_for(device_cookie, email)
        # Counted before argon2 runs, so parallel guesses can't all pass the check at once.
        if not self._limiter.try_acquire(email, client_ip, device):
            raise RateLimitedError()

        user = self._users.get_by_email(email)
        # Always run argon2 (against a dummy hash for unknown emails) and return one message for
        # every failure, so neither timing nor wording reveals which accounts exist or are disabled.
        password_ok = self._hasher.verify(user.password_hash if user else None, password)
        if not (user and password_ok and user.is_active):
            raise AuthenticationError(INVALID_CREDENTIALS)

        self._limiter.record_success(email, client_ip, device)
        if self._hasher.needs_rehash(user.password_hash):
            user.password_hash = self._hasher.hash(password)

        now = datetime.now(UTC)
        self._sessions.delete_expired(now, idle_before=now - self._idle)
        if previous_token:  # logging in again replaces this browser's old session
            self._sessions.delete(hash_token(previous_token))
        token = secrets.token_urlsafe(32)
        self._sessions.add(
            Session(
                token_hash=hash_token(token),
                user_id=user.id,
                created_at=now,
                last_seen_at=now,
                expires_at=now + self._absolute,
            )
        )
        self._sessions.keep_newest(user.id, self._max_sessions)  # bounded rows per user
        return token, user, self._device_cookies.issue(email)

    def authenticate(self, token: str | None) -> User:
        """Raises AuthenticationError for a missing, unknown, expired or revoked session. Dead
        sessions are deleted first; the caller commits that before answering 401."""
        if not token:
            raise AuthenticationError()
        token_hash = hash_token(token)
        session = self._sessions.get(token_hash)
        now = datetime.now(UTC)
        if session is None or session.expires_at <= now or session.last_seen_at + self._idle <= now:
            if session is not None:
                self._sessions.delete(token_hash)
            raise AuthenticationError()

        user = self._users.get(session.user_id)
        if user is None or not user.is_active:
            self._sessions.delete(token_hash)
            raise AuthenticationError()

        if now - session.last_seen_at >= TOUCH_INTERVAL:
            session.last_seen_at = now
        return user

    def change_password(self, user: User, current: str, new: str, client_ip: str, token: str | None) -> User:
        """The user's own change. Ends their other sessions (a thief's included) and keeps this one."""
        self._audit.record("password.change", actor=user.id, ip=client_ip)
        # Same limiter as login: a stolen session must not become a way to guess the password.
        if not self._limiter.try_acquire(user.email, client_ip):
            raise RateLimitedError("Too many attempts. Try again later.")
        if not self._hasher.verify(user.password_hash, current):
            raise ValidationError("Current password is incorrect")
        if new == current:
            raise ValidationError("Choose a password different from the current one")
        self._limiter.record_success(user.email, client_ip)
        user.password_hash = self._hasher.hash(new)
        user.must_change_password = False
        self._sessions.delete_for_user(user.id, except_token_hash=hash_token(token) if token else None)
        return user

    def logout(self, token: str | None) -> None:
        if token:
            self._sessions.delete(hash_token(token))
