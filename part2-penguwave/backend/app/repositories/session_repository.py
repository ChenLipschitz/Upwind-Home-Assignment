from datetime import datetime

from sqlalchemy import delete, or_, select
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

    def delete_for_user(self, user_id: str, except_token_hash: str | None = None) -> None:
        statement = delete(Session).where(Session.user_id == user_id)
        if except_token_hash is not None:
            statement = statement.where(Session.token_hash != except_token_hash)
        self._session.execute(statement)

    def keep_newest(self, user_id: str, keep: int) -> None:
        """Ends the user's oldest sessions beyond `keep`."""
        oldest = (
            select(Session.token_hash)
            .where(Session.user_id == user_id)
            .order_by(Session.created_at.desc())
            .offset(keep)
        )
        self._session.execute(delete(Session).where(Session.token_hash.in_(oldest)))

    def delete_expired(self, now: datetime, idle_before: datetime) -> None:
        """Removes sessions past their absolute expiry or idle for too long."""
        self._session.execute(
            delete(Session).where(or_(Session.expires_at <= now, Session.last_seen_at <= idle_before))
        )
