import os
from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from app.domain.models import Base


class Database:
    """Owns the engine and hands out one SQLAlchemy session (unit of work) per request."""

    def __init__(self, url: str):
        is_sqlite = url.startswith("sqlite")
        # timeout: how long a writer waits for SQLite's single write lock before failing.
        connect_args = {"check_same_thread": False, "timeout": 15} if is_sqlite else {}
        # hide_parameters: a failed query's log line must not carry its values (hashes, emails).
        self._engine = create_engine(url, connect_args=connect_args, hide_parameters=True)
        if is_sqlite:
            # SQLite ignores foreign keys (and so ON DELETE CASCADE) unless asked per connection.
            event.listen(self._engine, "connect", self._enable_sqlite_foreign_keys)
        self._session_factory = sessionmaker(self._engine, expire_on_commit=False)

    @staticmethod
    def _enable_sqlite_foreign_keys(dbapi_connection, _record) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        # WAL: readers never wait for the writer, so event lists stay fast while users are changed.
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.close()

    def create_schema(self) -> None:
        Base.metadata.create_all(self._engine)
        database_file = self._engine.url.database
        if self._engine.url.get_backend_name() == "sqlite" and database_file and database_file != ":memory:":
            os.chmod(database_file, 0o600)  # password hashes inside: owner-only, not world-readable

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
