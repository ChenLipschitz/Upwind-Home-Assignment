"""Alembic environment. The app runs migrations itself on startup (Database.create_schema), passing
its own connection; the alembic CLI (backend/alembic.ini) connects with the app's settings."""

from alembic import context
from sqlalchemy import Connection, create_engine

from app.domain.models import Base

config = context.config


def run_migrations(connection: Connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=Base.metadata,
        # SQLite can't ALTER most things: batch mode copies the table instead.
        render_as_batch=connection.dialect.name == "sqlite",
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


connection = config.attributes.get("connection")
if connection is not None:
    run_migrations(connection)
else:
    from app.config import Settings

    with create_engine(Settings().database_url).begin() as cli_connection:
        run_migrations(cli_connection)
