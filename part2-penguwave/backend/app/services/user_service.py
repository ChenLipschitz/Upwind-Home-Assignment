import logging
import uuid
from datetime import UTC, datetime

from sqlalchemy.exc import IntegrityError

from app.domain.enums import Role, UserStatus
from app.domain.errors import ConflictError, NotFoundError, ValidationError
from app.domain.models import User
from app.domain.schemas import UserCreate, UserUpdate
from app.repositories.session_repository import SessionRepository
from app.repositories.user_repository import UserRepository
from app.services.password_hasher import PasswordHasher

audit = logging.getLogger("penguwave.audit")


class UserService:
    """User management. Callers are already known to be admins (see AccessPolicy); this class
    enforces the rules that keep the system manageable: nobody can lock themselves out, and there
    is always at least one active admin."""

    def __init__(self, users: UserRepository, sessions: SessionRepository, hasher: PasswordHasher):
        self._users = users
        self._sessions = sessions
        self._hasher = hasher

    def list(self) -> list[User]:
        return self._users.list()

    def create(self, actor: User, data: UserCreate) -> User:
        email = data.email.lower()
        if self._users.get_by_email(email):
            raise ConflictError("A user with this email already exists")
        user = User(
            id=f"usr-{uuid.uuid4().hex}",
            email=email,
            password_hash=self._hasher.hash(data.password),
            role=data.role,
            status=UserStatus.ACTIVE,
            created_at=datetime.now(UTC),
        )
        try:
            self._users.add(user)
        except IntegrityError:  # concurrent create with the same email
            raise ConflictError("A user with this email already exists") from None
        audit.info("user.created actor=%s user=%s role=%s", actor.id, user.id, user.role)
        return user

    def update(self, actor: User, user_id: str, data: UserUpdate) -> User:
        if data.role is None and data.status is None:
            raise ValidationError("Provide a role and/or status to update")
        user = self._get(user_id)
        if user.id == actor.id:
            raise ValidationError("You cannot change your own role or status")

        loses_admin = user.is_admin and user.is_active and (
            (data.role is not None and data.role != Role.ADMIN)
            or (data.status is not None and data.status != UserStatus.ACTIVE)
        )
        if loses_admin:
            self._ensure_not_last_admin()

        changes = data.model_dump(exclude_none=True)
        for field, value in changes.items():
            setattr(user, field, value)
        # Privileges changed: force a fresh login so no session keeps the old role.
        self._sessions.delete_for_user(user.id)
        audit.info("user.updated actor=%s user=%s changes=%s", actor.id, user.id, changes)
        return user

    def delete(self, actor: User, user_id: str) -> None:
        user = self._get(user_id)
        if user.id == actor.id:
            raise ValidationError("You cannot delete your own account")
        if user.is_admin and user.is_active:
            self._ensure_not_last_admin()
        self._sessions.delete_for_user(user.id)
        self._users.delete(user)
        audit.info("user.deleted actor=%s user=%s", actor.id, user.id)

    def _get(self, user_id: str) -> User:
        user = self._users.get(user_id)
        if user is None:
            raise NotFoundError("User not found")
        return user

    def _ensure_not_last_admin(self) -> None:
        if self._users.count_active_admins() <= 1:
            raise ValidationError("At least one active admin must remain")
