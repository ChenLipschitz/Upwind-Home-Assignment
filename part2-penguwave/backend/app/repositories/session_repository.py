from datetime import datetime

from sqlalchemy import delete
from sqlalchemy.orm import Session as DbSession

from app.domain.models import Session


class SessionRepository:
    def __init__(self, session: DbSession):
        self._session = session

    def add(self, login_session: Session) -> None:
        self._session.add(login_session)
        self._session.flush()

    def get(self, token_hash: str) -> Session | None:
        return self._session.get(Session, token_hash)

    def delete(self, token_hash: str) -> None:
        self._session.execute(delete(Session).where(Session.token_hash == token_hash))

    def delete_for_user(self, user_id: str) -> None:
        self._session.execute(delete(Session).where(Session.user_id == user_id))

    def delete_expired(self, now: datetime) -> None:
        self._session.execute(delete(Session).where(Session.expires_at <= now))
