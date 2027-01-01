"""Password lifecycle: users change their own password, admins reset a leaked or forgotten one, and an
admin-chosen password must be replaced before the account can do anything else."""

import logging

from fastapi.testclient import TestClient
from sqlalchemy import text

from app.config import Settings
from app.main import create_app
from tests.conftest import ADMIN, ANALYST, PASSWORDS, VIEWER, write_seed_file

NEW = "a-brand-new-password"
CHANGE_REQUIRED = {"error": "Change your password to continue"}


def change(client: TestClient, current: str, new: str):
    return client.post("/api/auth/password", json={"current_password": current, "new_password": new})


def login_status(app, email: str, password: str) -> int:
    return TestClient(app).post("/api/auth/login", json={"email": email, "password": password}).status_code


def test_change_needs_the_current_password_and_a_different_new_one(analyst):
    assert (change(analyst, "wrong-current-pw", NEW).status_code, change(analyst, "wrong-current-pw", NEW).json()) == (
        400,
        {"error": "Current password is incorrect"},
    )
    same = change(analyst, PASSWORDS[ANALYST], PASSWORDS[ANALYST])
    assert (same.status_code, same.json()) == (400, {"error": "Choose a password different from the current one"})
    assert change(analyst, PASSWORDS[ANALYST], "short").status_code == 400  # policy: 12+ characters
    assert analyst.get("/api/auth/me").status_code == 200  # a refused change never signs you out


def test_change_keeps_this_session_and_ends_every_other_one(app, login):
    here, elsewhere = login(ANALYST), login(ANALYST)
    response = change(here, PASSWORDS[ANALYST], NEW)
    assert response.status_code == 200 and response.json()["must_change_password"] is False
    assert here.get("/api/events").status_code == 200
    assert elsewhere.get("/api/auth/me").status_code == 401  # e.g. a thief's stolen session
    assert login_status(app, ANALYST, PASSWORDS[ANALYST]) == 401
    assert login_status(app, ANALYST, NEW) == 200


def test_guessing_the_current_password_is_rate_limited(analyst):
    for _ in range(3):  # conftest: 3 attempts per account and client
        assert change(analyst, "wrong-current-pw", NEW).status_code == 400
    assert change(analyst, PASSWORDS[ANALYST], NEW).status_code == 429


def test_change_requires_a_session(client):
    assert change(client, PASSWORDS[ANALYST], NEW).status_code == 401


def test_admin_reset_forces_a_change_and_ends_all_sessions(app, admin, analyst, caplog):
    caplog.set_level(logging.INFO, logger="penguwave.audit")
    reset = admin.post("/api/users/usr-002/password", json={"password": "temporary-password-1"})
    assert reset.status_code == 200 and reset.json()["must_change_password"] is True
    assert "temporary-password-1" not in reset.text
    assert analyst.get("/api/auth/me").status_code == 401  # signed out everywhere
    assert login_status(app, ANALYST, PASSWORDS[ANALYST]) == 401
    assert any("user.password_reset actor=usr-001 target=usr-002 result=success" in r.message for r in caplog.records)
    assert not any("temporary-password-1" in r.message for r in caplog.records)

    user = TestClient(app)
    assert user.post("/api/auth/login", json={"email": ANALYST, "password": "temporary-password-1"}).status_code == 200
    assert user.get("/api/events").json() == CHANGE_REQUIRED
    assert change(user, "temporary-password-1", NEW).status_code == 200
    assert user.get("/api/events").status_code == 200


def test_reset_rules(admin, analyst):
    body = {"password": "temporary-password-1"}
    own = admin.post("/api/users/usr-001/password", json=body)
    assert (own.status_code, own.json()) == (400, {"error": "Change your own password from your account, not here"})
    assert admin.post("/api/users/usr-404/password", json=body).status_code == 404
    assert admin.post("/api/users/usr-002/password", json={"password": "short"}).status_code == 400
    assert admin.post("/api/users/usr-002/password", json={**body, "role": "admin"}).status_code == 400
    assert analyst.post("/api/users/usr-001/password", json=body).status_code == 403  # non-admins can't


def test_a_user_created_by_an_admin_must_change_the_password_first(app, admin):
    created = admin.post("/api/users", json={"email": "new@penguwave.io", "password": "chosen-by-admin", "role": "admin"})
    assert created.json()["must_change_password"] is True
    user = TestClient(app)
    login = user.post("/api/auth/login", json={"email": "new@penguwave.io", "password": "chosen-by-admin"})
    assert login.status_code == 200 and login.json()["user"]["must_change_password"] is True

    # Only who-am-I, logout and the change itself work until then; the API answers 403 to the rest.
    for method, path in [("GET", "/api/events"), ("GET", "/api/events/evt-001"), ("GET", "/api/users"),
                         ("POST", "/api/users"), ("PATCH", "/api/users/usr-002"), ("DELETE", "/api/users/usr-002")]:
        response = user.request(method, path, json={"role": "viewer"} if method in ("POST", "PATCH") else None)
        assert (response.status_code, response.json()) == (403, CHANGE_REQUIRED), (method, path)
    assert user.get("/api/auth/me").json()["must_change_password"] is True

    assert change(user, "chosen-by-admin", NEW).status_code == 200
    assert user.get("/api/users").status_code == 200
    assert user.post("/api/auth/logout").status_code == 200


def test_a_seed_entry_can_require_a_password_change(tmp_path):
    """must_change_password in the seed file is honoured: that user must choose their own first."""
    seed = write_seed_file(tmp_path / "seed.json", PASSWORDS, **{ANALYST: {"must_change_password": True}})
    settings = Settings(
        _env_file=None,
        database_url=f"sqlite:///{tmp_path / 'seed.db'}",
        cookie_secure=False,  # the test client talks plain http
        seed_demo_users=True,
        seed_users_file=seed,
    )
    with TestClient(create_app(settings)) as client:
        with client.app.state.container.database.session() as db:
            flags = dict(db.execute(text("SELECT email, must_change_password FROM users")).all())
        assert {email: bool(flag) for email, flag in flags.items()} == {ADMIN: False, ANALYST: True, VIEWER: False}
        client.post("/api/auth/login", json={"email": ANALYST, "password": PASSWORDS[ANALYST]})
        assert client.get("/api/events").status_code == 403  # change your password first
