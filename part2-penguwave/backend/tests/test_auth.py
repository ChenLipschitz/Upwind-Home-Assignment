from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient
from sqlalchemy import select, update

from app.config import Settings
from app.domain.models import Session, User
from app.main import create_app
from tests.conftest import ADMIN, ANALYST, PASSWORDS, VIEWER

GENERIC = {"error": "Invalid email or password"}


def test_login_sets_httponly_strict_cookie_and_never_returns_the_token(client):
    response = client.post("/api/auth/login", json={"email": ADMIN, "password": PASSWORDS[ADMIN]})
    assert response.status_code == 200
    assert response.json() == {
        "user": {"id": "usr-001", "email": ADMIN, "role": "admin", "status": "active", "must_change_password": False}
    }
    cookie = response.headers["set-cookie"]
    assert "HttpOnly" in cookie and "SameSite=strict" in cookie and "Path=/api" in cookie
    assert client.get("/api/auth/me").json()["email"] == ADMIN


def test_email_is_case_insensitive(client):
    response = client.post("/api/auth/login", json={"email": "Admin@PenguWave.io", "password": PASSWORDS[ADMIN]})
    assert response.status_code == 200


def test_wrong_password_unknown_email_and_disabled_user_look_identical(client):
    attempts = [
        {"email": ADMIN, "password": "wrong-password"},
        {"email": "nobody@penguwave.io", "password": "whatever"},
        {"email": VIEWER, "password": PASSWORDS[VIEWER]},  # correct password, but disabled
    ]
    for body in attempts:
        response = client.post("/api/auth/login", json=body)
        assert (response.status_code, response.json()) == (401, GENERIC)
        assert "set-cookie" not in response.headers


def test_unauthenticated_requests_are_rejected(client):
    for method, path in [
        ("GET", "/api/auth/me"),
        ("GET", "/api/events"),
        ("GET", "/api/events/evt-001"),
        ("GET", "/api/users"),
        ("POST", "/api/users"),
        ("PATCH", "/api/users/usr-002"),
        ("DELETE", "/api/users/usr-002"),
    ]:
        response = client.request(method, path, json={})
        assert response.status_code == 401, (method, path)
        assert response.json() == {"error": "Authentication required"}


def test_forged_token_is_rejected(client):
    client.cookies.set("pw_session", "forged-token", path="/api")
    assert client.get("/api/auth/me").status_code == 401


def test_logout_revokes_the_session_server_side(admin):
    token = admin.cookies.get("pw_session")
    assert admin.post("/api/auth/logout").json() == {"message": "Logged out"}
    replay = TestClient(admin.app)
    replay.cookies.set("pw_session", token, path="/api")
    assert replay.get("/api/auth/me").status_code == 401


def test_idle_session_expires(app, admin):
    stale = datetime.now(UTC) - timedelta(hours=1)
    with app.state.container.database.session() as db:
        db.execute(update(Session).values(last_seen_at=stale))
    assert admin.get("/api/auth/me").status_code == 401


def test_absolute_session_lifetime(app, admin):
    with app.state.container.database.session() as db:
        db.execute(update(Session).values(expires_at=datetime.now(UTC) - timedelta(seconds=1)))
    assert admin.get("/api/auth/me").status_code == 401


def test_repeated_failures_are_rate_limited_even_with_the_right_password(client):
    for _ in range(3):
        assert client.post("/api/auth/login", json={"email": ANALYST, "password": "nope"}).status_code == 401
    response = client.post("/api/auth/login", json={"email": ANALYST, "password": PASSWORDS[ANALYST]})
    assert response.status_code == 429


def test_password_is_stored_as_argon2_hash(app):
    with app.state.container.database.session() as db:
        users = db.scalars(select(User)).all()
    for user in users:
        assert user.password_hash.startswith("$argon2id$")
        assert PASSWORDS[user.email] not in user.password_hash


def test_users_and_sessions_survive_a_restart(settings: Settings, admin):
    created = admin.post(
        "/api/users", json={"email": "new@penguwave.io", "password": "a-long-password", "role": "analyst"}
    )
    assert created.status_code == 201
    token = admin.cookies.get("pw_session")

    with TestClient(create_app(settings)) as restarted:
        restarted.cookies.set("pw_session", token, path="/api")
        emails = [u["email"] for u in restarted.get("/api/users").json()]
    assert "new@penguwave.io" in emails
