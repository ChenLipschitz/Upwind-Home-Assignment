"""The threat test plan: one test per row, and each docstring quotes the row it proves.

 1. A signed-out visitor requests events → 401.
 2. An analyst sends a direct request to create a user → 403, no account created.
 3. Two users have different assigned events → each list contains only their events.
 4. An analyst requests another person's event → the same 404 as a missing event.
 5. An admin is demoted while signed in on two devices → both sessions lose access immediately.
 6. A user logs out or the session expires → the old token no longer works.
 7. An event description or search term contains HTML → literal text, no code runs.
 8. A cross-site request tries to change a role → rejected, role unchanged.
 9. A request includes an unexpected field → rejected, record unchanged.
10. Unknown email or wrong password → the same generic failure.
11. A client exceeds the login limit → 429.
12. Admin lists users, or the database fails → no hashes, tokens, stack traces or SQL.

The Playwright suite (frontend/e2e) replays most rows in a real browser. Threat IDs (T1…, D1…) are
from THREAT_THINKING.md; DESIGN.md maps each one to its protection and tests."""

import json
import logging

from fastapi.testclient import TestClient
from sqlalchemy import func, select, text

from app.config import Settings
from app.domain.models import Session
from app.domain.schemas import Event
from app.main import create_app
from app.repositories.event_repository import InMemoryEventRepository
from tests.conftest import ADMIN, ANALYST, PASSWORDS, VIEWER, create_ready_user, sqlite_only

EVENTS = json.loads(Settings(_env_file=None).events_file.read_text())


def own_ids(user_id: str) -> set[str]:
    return {e["id"] for e in EVENTS if e["userId"] == user_id}


def user_row(admin: TestClient, user_id: str) -> dict:
    return next(u for u in admin.get("/api/users").json() if u["id"] == user_id)


def session_count(app) -> int:
    with app.state.container.database.session() as db:
        return db.scalar(select(func.count()).select_from(Session))


def test_row_01_signed_out_visitor_requests_events(client):
    """A signed-out visitor requests events. → 401 Unauthorized."""
    assert client.get("/api/events").status_code == 401
    assert client.get("/api/events/evt-001").status_code == 401


def test_row_02_analyst_cannot_create_a_user(analyst, admin, client):
    """An analyst sends a direct request to create a user. → 403 Forbidden. No account is created."""
    body = {"email": "sneaky@penguwave.io", "password": "sneaky-password-1", "role": "admin"}
    assert analyst.post("/api/users", json=body).status_code == 403
    assert "sneaky@penguwave.io" not in [u["email"] for u in admin.get("/api/users").json()]
    login = client.post("/api/auth/login", json={"email": body["email"], "password": body["password"]})
    assert login.status_code == 401


def test_row_03_two_users_each_see_only_their_assigned_events(admin, login):
    """Two analysts have different assigned events. → Each list contains only that analyst's events."""
    admin.patch("/api/users/usr-003", json={"status": "active"})
    analyst, viewer = login(ANALYST), login(VIEWER)
    analyst_ids = {e["id"] for e in analyst.get("/api/events").json()}
    viewer_ids = {e["id"] for e in viewer.get("/api/events").json()}

    assert analyst_ids == own_ids("usr-002") and viewer_ids == own_ids("usr-003")
    assert analyst_ids and viewer_ids and not analyst_ids & viewer_ids
    for event_id in viewer_ids:
        assert analyst.get(f"/api/events/{event_id}").status_code == 404
    for event_id in analyst_ids:
        assert viewer.get(f"/api/events/{event_id}").status_code == 404


def test_row_04_someone_elses_event_looks_exactly_like_a_missing_one(analyst):
    """An analyst requests another person's event. → Same 404 response as a missing event."""
    others = next(e["id"] for e in EVENTS if e["userId"] != "usr-002")
    foreign, missing = analyst.get(f"/api/events/{others}"), analyst.get("/api/events/evt-does-not-exist")
    assert foreign.status_code == missing.status_code == 404
    assert foreign.content == missing.content
    assert dict(foreign.headers) == dict(missing.headers)


def test_row_05_admin_demoted_on_two_devices_loses_access_on_both(admin, app):
    """An admin is demoted while signed in on two devices. → Both old sessions lose access immediately."""
    second = {"email": "admin2@penguwave.io", "password": "second-admin-pass", "role": "admin"}
    admin2_id = create_ready_user(app, admin, second)
    laptop, phone = TestClient(app), TestClient(app)
    for device in (laptop, phone):
        assert device.post("/api/auth/login", json={"email": second["email"], "password": second["password"]}).status_code == 200
        assert device.get("/api/users").status_code == 200

    assert admin.patch(f"/api/users/{admin2_id}", json={"role": "analyst"}).status_code == 200
    assert laptop.get("/api/users").status_code == 401
    assert phone.get("/api/users").status_code == 401


def test_row_06_logout_and_expiry_end_the_token_and_remove_the_session(app, admin, analyst):
    """A user logs out or the session expires. → The old token no longer grants access."""
    before = session_count(app)
    token = admin.cookies.get("pw_session")
    admin.post("/api/auth/logout")
    replay = TestClient(app)
    replay.cookies.set("pw_session", token, path="/api")
    assert replay.get("/api/auth/me").status_code == 401

    with app.state.container.database.session() as db:  # make the analyst's session idle-expired
        db.execute(text("UPDATE sessions SET last_seen_at = '2000-01-01 00:00:00'"))
    assert analyst.get("/api/auth/me").status_code == 401
    assert session_count(app) == before - 2  # both rows are gone, not just refused


EVENT_HTML = Event(
    id="evt-html", timestamp="2025-02-18T10:00:00Z", severity="HIGH",
    title='<img src=x onerror="alert(1)">', description="<script>alert(document.cookie)</script>",
    assetHostname="<b>host</b>", assetIp="10.0.0.1", sourceIp="10.0.0.2", tags=("<i>x</i>",), userId="usr-002",
)


def HtmlEvents() -> InMemoryEventRepository:
    return InMemoryEventRepository([EVENT_HTML])


def test_row_07_html_in_an_event_is_served_as_inert_data(settings):
    """An event description or search term contains HTML. → It appears as literal text. No code runs.
    (The API half: the text comes back byte-for-byte as JSON that browsers won't render. The browser
    half is frontend/src/pages/EventsPage.test.tsx.)"""
    with TestClient(create_app(settings, events=HtmlEvents())) as client:
        client.post("/api/auth/login", json={"email": ANALYST, "password": PASSWORDS[ANALYST]})
        response = client.get("/api/events/evt-html")
    assert response.json()["description"] == "<script>alert(document.cookie)</script>"
    assert response.json()["title"] == '<img src=x onerror="alert(1)">'
    assert response.headers["content-type"] == "application/json"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["content-security-policy"].startswith("default-src 'none'")


def test_row_08_cross_site_role_change_is_rejected_and_role_unchanged(admin):
    """A cross-site request tries to change a role. → The server rejects it and the role stays unchanged."""
    for headers in (
        {"Origin": "https://evil.example"},
        {"Origin": "http://localhost:5173.evil.example"},  # look-alike
        {"Origin": "null"},  # sandboxed iframes, file:// pages
        {"Sec-Fetch-Site": "cross-site"},
    ):
        assert admin.patch("/api/users/usr-002", json={"role": "admin"}, headers=headers).status_code == 403
    assert user_row(admin, "usr-002")["role"] == "analyst"


def test_row_09_unexpected_field_is_rejected_and_record_unchanged(admin):
    """A request includes an unexpected field. → The server rejects it without changing the record."""
    before = user_row(admin, "usr-002")
    for body in ({"role": "admin", "id": "usr-001"}, {"status": "disabled", "password_hash": "x"}, {"role": "admin", "email": "a@b.io"}):
        assert admin.patch("/api/users/usr-002", json=body).status_code == 400
    assert user_row(admin, "usr-002") == before

    create = {"email": "extra@penguwave.io", "password": "extra-field-pass", "role": "viewer", "status": "disabled"}
    assert admin.post("/api/users", json=create).status_code == 400
    assert "extra@penguwave.io" not in [u["email"] for u in admin.get("/api/users").json()]


def test_row_10_unknown_email_and_wrong_password_get_the_same_failure(client):
    """Someone submits an unknown email or a wrong password. → Both receive the same generic login failure."""
    unknown = client.post("/api/auth/login", json={"email": "ghost@penguwave.io", "password": "whatever-123"})
    wrong = client.post("/api/auth/login", json={"email": ADMIN, "password": "wrong-password-1"})
    assert (unknown.status_code, unknown.json()) == (wrong.status_code, wrong.json()) == (401, {"error": "Invalid email or password"})
    assert dict(unknown.headers) == dict(wrong.headers)


def test_row_11_exceeding_the_login_limit_is_throttled(client):
    """A client exceeds the configured login limit. → The server throttles further attempts with 429.
    Covers guessing one account from one client, and one client spraying many accounts. The
    per-account limit across many clients is test_hardening's test_one_account_is_limited_across_ips."""
    for _ in range(3):  # conftest: 3 attempts per (account, client)
        assert client.post("/api/auth/login", json={"email": ANALYST, "password": "nope-nope"}).status_code == 401
    assert client.post("/api/auth/login", json={"email": ANALYST, "password": PASSWORDS[ANALYST]}).status_code == 429

    # Per client: 12 attempts in all (3 above + 9 now), whichever accounts they target.
    statuses = [
        client.post("/api/auth/login", json={"email": f"spray{i}@penguwave.io", "password": "nope-nope"}).status_code
        for i in range(12)
    ]
    assert statuses == [401] * 9 + [429] * 3


@sqlite_only  # forces the failure with an SQLite trigger
def test_row_12_no_secrets_in_responses_even_when_the_database_fails(admin, app, caplog):
    """An admin lists users or the database returns an error. → Responses contain no password hashes,
    tokens, stack traces or SQL details."""
    listed = admin.get("/api/users").text
    assert "argon2" not in listed and "token" not in listed
    assert '"password"' not in listed and "password_hash" not in listed  # only must_change_password

    with app.state.container.database.session() as db:
        db.execute(text("CREATE TRIGGER fail_sessions BEFORE INSERT ON sessions BEGIN SELECT RAISE(ABORT, 'disk on fire'); END"))
    client = TestClient(app, raise_server_exceptions=False)
    with caplog.at_level(logging.ERROR):
        response = client.post("/api/auth/login", json={"email": ADMIN, "password": PASSWORDS[ADMIN]})

    assert (response.status_code, response.json()) == (500, {"error": "Internal server error"})
    for leak in ("Traceback", "INSERT", "sessions", "disk on fire", "usr-001"):
        assert leak not in response.text
    assert response.headers["cache-control"] == "no-store"  # security headers on 500s too
    assert response.headers["x-content-type-options"] == "nosniff"
    logged = caplog.text
    assert "disk on fire" in logged  # the server keeps the diagnostic...
    assert "[parameters:" not in logged and "usr-001" not in logged  # ...but not the query's values
