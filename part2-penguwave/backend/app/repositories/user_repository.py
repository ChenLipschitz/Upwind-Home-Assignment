from sqlalchemy import ColumnElement, delete, exists, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, aliased

from app.domain.enums import Role, UserStatus
from app.domain.errors import ConflictError
from app.domain.models import User


class UserRepository:
    def __init__(self, session: Session):
        self._session = session

    def get(self, user_id: str) -> User | None:
        return self._session.get(User, user_id)

    def get_by_email(self, email: str) -> User | None:
        return self._session.scalar(select(User).where(User.email == email))

    def list(self, limit: int, offset: int) -> list[User]:
        query = select(User).order_by(User.created_at, User.id).limit(limit).offset(offset)
        return list(self._session.scalars(query))

    def count(self) -> int:
        return self._session.scalar(select(func.count()).select_from(User)) or 0

    def exists(self, user_id: str) -> bool:
        return bool(self._session.scalar(select(exists().where(User.id == user_id))))

    def is_active_admin(self, user_id: str) -> bool:
        return bool(self._session.scalar(select(self._active_admin(user_id))))

    def add(self, user: User) -> User:
        """Raises ConflictError if the email is taken (also when two requests race to create it)."""
        self._session.add(user)
        try:
            self._session.flush()
        except IntegrityError:  # the request's transaction is rolled back as the error propagates
            raise ConflictError("A user with this email already exists") from None
        return user

    def update_guarded(self, user: User, actor_id: str, values: dict, keep_another_admin: bool) -> bool:
        """Applies `values` only if the actor is still an active admin and, when asked, another
        active admin remains. UserService decides which rules apply; this method only makes the
        check and the write one SQL statement, so two concurrent requests can't both pass the check
        (e.g. two admins demoting each other at the same moment)."""
        self._lock_active_admins()
        statement = update(User).where(*self._guards(user.id, actor_id, keep_another_admin)).values(**values)
        changed = self._session.execute(statement.execution_options(synchronize_session=False)).rowcount == 1
        if changed:
            self._session.refresh(user)  # only then: the row may be gone (deleted concurrently)
        return changed

    def delete_guarded(self, user: User, actor_id: str, keep_another_admin: bool) -> bool:
        self._lock_active_admins()
        statement = delete(User).where(*self._guards(user.id, actor_id, keep_another_admin))
        deleted = self._session.execute(statement.execution_options(synchronize_session=False)).rowcount == 1
        if deleted:
            self._session.expunge(user)
        return deleted

    def _lock_active_admins(self) -> None:
        """Serialises changes that could affect the admin guards. On Postgres two transactions can
        update *different* rows at once, each seeing the other's admin as still active; locking the
        active admin rows (FOR UPDATE) makes the second wait and then re-check against the first's
        result. SQLite already allows one writer at a time, and SQLAlchemy omits FOR UPDATE there."""
        locked = select(User.id).where(User.role == Role.ADMIN, User.status == UserStatus.ACTIVE).with_for_update()
        self._session.execute(locked).all()

    def _guards(self, user_id: str, actor_id: str, keep_another_admin: bool) -> list[ColumnElement[bool]]:
        guards = [User.id == user_id, self._active_admin(actor_id)]
        if keep_another_admin:
            other = aliased(User)
            others = (
                select(func.count())
                .select_from(other)
                .where(other.role == Role.ADMIN, other.status == UserStatus.ACTIVE, other.id != user_id)
                .scalar_subquery()
            )
            guards.append(others >= 1)
        return guards

    @staticmethod
    def _active_admin(user_id: str) -> ColumnElement[bool]:
        admin = aliased(User)
        return exists().where(admin.id == user_id, admin.role == Role.ADMIN, admin.status == UserStatus.ACTIVE)
