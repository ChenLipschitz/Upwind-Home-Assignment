from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.domain.enums import Role, UserStatus
from app.domain.models import User


class UserRepository:
    def __init__(self, session: Session):
        self._session = session

    def get(self, user_id: str) -> User | None:
        return self._session.get(User, user_id)

    def get_by_email(self, email: str) -> User | None:
        return self._session.scalar(select(User).where(User.email == email))

    def list(self) -> list[User]:
        return list(self._session.scalars(select(User).order_by(User.created_at, User.id)))

    def count(self) -> int:
        return self._session.scalar(select(func.count()).select_from(User)) or 0

    def count_active_admins(self) -> int:
        query = select(func.count()).where(User.role == Role.ADMIN, User.status == UserStatus.ACTIVE)
        return self._session.scalar(query) or 0

    def add(self, user: User) -> User:
        self._session.add(user)
        self._session.flush()
        return user

    def delete(self, user: User) -> None:
        self._session.delete(user)
        self._session.flush()
