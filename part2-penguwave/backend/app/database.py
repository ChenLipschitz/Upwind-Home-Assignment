from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from app.domain.models import Base


class Database:
    """Owns the engine and hands out one SQLAlchemy session (unit of work) per request."""

    def __init__(self, url: str):
        is_sqlite = url.startswith("sqlite")
        connect_args = {"check_same_thread": False} if is_sqlite else {}
        self._engine = create_engine(url, connect_args=connect_args)
        if is_sqlite:
            # SQLite ignores foreign keys (and so ON DELETE CASCADE) unless asked per connection.
            event.listen(self._engine, "connect", self._enable_sqlite_foreign_keys)
        self._session_factory = sessionmaker(self._engine, expire_on_commit=False)

    @staticmethod
    def _enable_sqlite_foreign_keys(dbapi_connection, _record) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    def create_schema(self) -> None:
        Base.metadata.create_all(self._engine)

    @contextmanager
    def session(self) -> Iterator[Session]:
        session = self._session_factory()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def dispose(self) -> None:
        self._engine.dispose()
