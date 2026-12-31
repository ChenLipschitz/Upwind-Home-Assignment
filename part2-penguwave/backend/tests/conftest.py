import os
from collections.abc import Callable, Iterator

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from app.config import Settings
from app.main import create_app

PASSWORDS = {
    "admin@penguwave.io": "admin-test-password",
    "analyst@penguwave.io": "analyst-test-password",
    "viewer@penguwave.io": "viewer-test-password",
}
ADMIN, ANALYST, VIEWER = PASSWORDS


# Run the whole suite against Postgres instead of SQLite:
#   PENGUWAVE_TEST_DATABASE_URL=postgresql+psycopg://user:pw@localhost:55432/db pytest
POSTGRES_URL = os.environ.get("PENGUWAVE_TEST_DATABASE_URL")
sqlite_only = pytest.mark.skipif(POSTGRES_URL is not None, reason="tests SQLite-specific behaviour")


def fresh_database(tmp_path) -> str:
    if not POSTGRES_URL:
        return f"sqlite:///{tmp_path / 'test.db'}"
    engine = create_engine(POSTGRES_URL)
    with engine.begin() as connection:  # every test starts from an empty schema
        connection.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public"))
    engine.dispose()
    return POSTGRES_URL


@pytest.fixture
def settings(tmp_path) -> Settings:
    return Settings(
        _env_file=None,  # tests must not depend on a developer's local .env
        database_url=fresh_database(tmp_path),
        cookie_secure=False,  # the test client talks plain http
        login_max_attempts=3,
        seed_demo_users=True,
        seed_admin_password=PASSWORDS[ADMIN],
        seed_analyst_password=PASSWORDS[ANALYST],
        seed_viewer_password=PASSWORDS[VIEWER],
    )


@pytest.fixture
def app(settings) -> Iterator[FastAPI]:
    app = create_app(settings)
    with TestClient(app):  # runs the lifespan: schema + seed
        yield app


@pytest.fixture
def client(app) -> TestClient:
    return TestClient(app)


@pytest.fixture
def login(app) -> Callable[[str], TestClient]:
    """Returns a fresh client (its own cookie jar) logged in as the given seeded user."""

    def _login(email: str) -> TestClient:
        client = TestClient(app)
        response = client.post("/api/auth/login", json={"email": email, "password": PASSWORDS[email]})
        assert response.status_code == 200, response.text
        return client

    return _login


@pytest.fixture
def admin(login) -> TestClient:
    return login(ADMIN)


@pytest.fixture
def analyst(login) -> TestClient:
    return login(ANALYST)
