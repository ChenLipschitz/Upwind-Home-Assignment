import uuid
from datetime import UTC, datetime

from app.domain.enums import Role, UserStatus
from app.domain.errors import ConflictError, ForbiddenError, NotFoundError, ValidationError
from app.domain.models import User
from app.domain.schemas import PasswordReset, UserCreate, UserUpdate
from app.repositories.session_repository import SessionRepository
from app.repositories.user_repository import UserRepository
from app.services.audit_log import AuditLog
from app.services.password_hasher import PasswordHasher

LAST_ADMIN = "At least one active admin must remain"


class UserService:
    """User management. Callers are already known to be admins (see AccessPolicy); this class
    enforces the rules that keep the system manageable: nobody can lock themselves out, and there
    is always at least one active admin. Every attempt is audited with its outcome."""

    def __init__(self, users: UserRepository, sessions: SessionRepository, hasher: PasswordHasher, audit: AuditLog):
        self._users = users
        self._sessions = sessions
        self._hasher = hasher
        self._audit = audit

    def list(self, limit: int, offset: int) -> tuple[list[User], int]:
        return self._users.list(limit, offset), self._users.count()

    def create(self, actor: User, data: UserCreate) -> User:
        email = data.email.lower()
        self._audit.record("user.create", actor.id, email, role=data.role)
        # Hash first, before touching the database: argon2 is slow, and SQLite allows one writer
        # at a time, so no lock may be held while it runs.
        password_hash = self._hasher.hash(data.password)
        if self._users.get_by_email(email):
            raise ConflictError("A user with this email already exists")
        user = User(
            id=f"usr-{uuid.uuid4().hex}",
            email=email,
            password_hash=password_hash,
            role=data.role,
            status=UserStatus.ACTIVE,
            created_at=datetime.now(UTC),
            must_change_password=True,  # the admin knows this password: the user replaces it
        )
        return self._users.add(user)  # raises ConflictError if a concurrent request took the email

    def update(self, actor: User, user_id: str, data: UserUpdate) -> User:
        changes = data.model_dump(exclude_none=True)
        self._audit.record("user.update", actor.id, user_id, **changes)
        if not changes:
            raise ValidationError("Provide a role and/or status to update")
        user = self._get(user_id)
        if user.id == actor.id:
            raise ValidationError("You cannot change your own role or status")

        loses_admin = user.is_admin and user.is_active and (
            changes.get("role", Role.ADMIN) != Role.ADMIN or changes.get("status", UserStatus.ACTIVE) != UserStatus.ACTIVE
        )
        if not self._users.update_guarded(user, actor.id, changes, keep_another_admin=loses_admin):
            self._raise_guard_failure(actor, user_id)
        # Privileges changed: end every session of that user, on every device.
        self._sessions.delete_for_user(user.id)
        return user

    def reset_password(self, actor: User, user_id: str, data: PasswordReset) -> User:
        """Sets a temporary password the user must replace at their next login, and ends all their
        sessions: the way to recover a leaked or forgotten password without deleting the account."""
        self._audit.record("user.password_reset", actor.id, user_id)
        password_hash = self._hasher.hash(data.password)  # before any DB access (see create)
        user = self._get(user_id)
        if user.id == actor.id:
            raise ValidationError("Change your own password from your account, not here")
        values = {"password_hash": password_hash, "must_change_password": True}
        if not self._users.update_guarded(user, actor.id, values, keep_another_admin=False):
            self._raise_guard_failure(actor, user_id)
        self._sessions.delete_for_user(user.id)
        return user

    def delete(self, actor: User, user_id: str) -> None:
        self._audit.record("user.delete", actor.id, user_id)
        user = self._get(user_id)
        if user.id == actor.id:
            raise ValidationError("You cannot delete your own account")
        # The user's sessions go with the row (ON DELETE CASCADE).
        if not self._users.delete_guarded(user, actor.id, keep_another_admin=user.is_admin and user.is_active):
            self._raise_guard_failure(actor, user_id)

    def _get(self, user_id: str) -> User:
        user = self._users.get(user_id)
        if user is None:
            raise NotFoundError("User not found")
        return user

    def _raise_guard_failure(self, actor: User, user_id: str) -> None:
        """Nothing was written. Explain why: a concurrent request deleted the user, the actor lost
        admin rights while this request was in flight, or no active admin would have remained."""
        if not self._users.exists(user_id):
            raise NotFoundError("User not found")
        if not self._users.is_active_admin(actor.id):
            raise ForbiddenError()
        raise ValidationError(LAST_ADMIN)
