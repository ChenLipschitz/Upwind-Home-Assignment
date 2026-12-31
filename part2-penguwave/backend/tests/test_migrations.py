"""Schema changes go through Alembic migrations, also for databases created before migrations existed."""

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config as AlembicConfig
from alembic.runtime.migration import MigrationContext
from sqlalchemy import create_engine, inspect, text

from app.database import MIGRATIONS_DIR, Database
from app.domain.models import Base
from tests.conftest import fresh_database


def alembic_config(connection) -> AlembicConfig:
    config = AlembicConfig()
    config.set_main_option("script_location", str(MIGRATIONS_DIR))
    config.attributes["connection"] = connection
    return config


def test_migrations_build_exactly_the_schema_the_models_describe(tmp_path):
    url = fresh_database(tmp_path)
    Database(url).create_schema()
    engine = create_engine(url)
    with engine.connect() as connection:
        context = MigrationContext.configure(connection, opts={"compare_type": True})
        assert compare_metadata(context, Base.metadata) == []  # nothing for autogenerate to add
        assert context.get_current_revision() == "0002"
    engine.dispose()


def test_a_database_from_before_migrations_is_adopted_and_upgraded(tmp_path):
    """Databases made by create_all (no alembic_version table) are stamped at the baseline, then
    upgraded: their users survive and get must_change_password = false."""
    url = fresh_database(tmp_path)
    engine = create_engine(url)
    with engine.begin() as connection:
        command.upgrade(alembic_config(connection), "0001")
        connection.execute(text("DROP TABLE alembic_version"))
        connection.execute(text(
            "INSERT INTO users (id, email, password_hash, role, status, created_at)"
            " VALUES ('usr-old', 'old@x.io', 'h', 'ADMIN', 'ACTIVE', '2026-01-01 00:00:00')"
        ))

    Database(url).create_schema()
    Database(url).create_schema()  # and starting again changes nothing

    with engine.connect() as connection:
        assert "must_change_password" in {c["name"] for c in inspect(connection).get_columns("users")}
        row = connection.execute(text("SELECT email, must_change_password FROM users")).one()
        assert (row.email, bool(row.must_change_password)) == ("old@x.io", False)
        assert connection.execute(text("SELECT version_num FROM alembic_version")).scalar() == "0002"
    engine.dispose()


def test_every_migration_can_be_undone(tmp_path):
    url = fresh_database(tmp_path)
    Database(url).create_schema()
    engine = create_engine(url)
    with engine.begin() as connection:
        command.downgrade(alembic_config(connection), "base")
        assert set(inspect(connection).get_table_names()) <= {"alembic_version"}
        command.upgrade(alembic_config(connection), "head")
    engine.dispose()
