import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from alembic import command
from alembic.config import Config as AlembicConfig
from sqlalchemy import create_engine, event, inspect
from sqlalchemy.orm import Session, sessionmaker

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"
# The schema that Base.metadata.create_all built before migrations existed.
BASELINE_REVISION = "0001"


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
        """Brings the database to the newest schema with the Alembic migrations in migrations/."""
        self._restrict_sqlite_files()
        config = AlembicConfig()
        config.set_main_option("script_location", str(MIGRATIONS_DIR))
        with self._engine.begin() as connection:
            config.attributes["connection"] = connection
            tables = set(inspect(connection).get_table_names())
            if "users" in tables and "alembic_version" not in tables:
                command.stamp(config, BASELINE_REVISION)  # made by create_all, before migrations existed
            command.upgrade(config, "head")

    def _restrict_sqlite_files(self) -> None:
        """Password hashes inside: owner-only, not world-readable. The database file must be 0600
        before the first connection, because SQLite gives the -wal and -shm files it creates the
        database file's permissions (they hold recent writes, hashes included)."""
        database_file = self._engine.url.database
        if self._engine.url.get_backend_name() != "sqlite" or not database_file or database_file == ":memory:":
            return
        os.close(os.open(database_file, os.O_CREAT | os.O_WRONLY, 0o600))
        for path in (database_file, f"{database_file}-wal", f"{database_file}-shm"):
            if os.path.exists(path):  # files left by an older version or a crash
                os.chmod(path, 0o600)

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
