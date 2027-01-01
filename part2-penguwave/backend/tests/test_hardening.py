"""Findings from the security review: races, session cleanup, limits, pagination, audit outcomes."""

import json
import logging
import os
import time
import shlex
import threading
from contextlib import contextmanager
from urllib.parse import quote
from concurrent.futures import ThreadPoolExecutor

from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from pydantic import ValidationError as PydanticValidationError

from app.config import BACKEND_DIR, Settings
from app.services.password_hasher import PasswordHasher
from app.domain.enums import Role, UserStatus
from app.repositories.user_repository import UserRepository
from app.main import create_app
from app.security.device_cookie import DeviceCookies
from app.services.rate_limiter import LoginRateLimiter
from app.services.user_service import UserService
from tests.conftest import ADMIN, ANALYST, PASSWORDS, create_ready_user, sqlite_only, write_seed_file

# The public demo passwords, as listed in the Part 2 README (local testing only).
DEMO_PASSWORDS = {
    "admin@penguwave.io": "PenguWave-Admin-1",
    "analyst@penguwave.io": "PenguWave-Analyst-1",
    "viewer@penguwave.io": "PenguWave-Viewer-1",
}


@contextmanager
def plain_db(client):
    with client.app.state.container.database.session() as db:
        yield db


def slow_clock():
    """Widens the gap between check and count, so a missing lock shows up despite the GIL."""
    time.sleep(0.001)
    return time.monotonic()


def test_parallel_attempts_cannot_get_past_the_login_limit():
    limiter = LoginRateLimiter(max_attempts=5, window_seconds=300, clock=slow_clock)
    with ThreadPoolExecutor(max_workers=30) as pool:
        allowed = list(pool.map(lambda _: limiter.try_acquire("victim@x.io", "1.2.3.4"), range(30)))
    assert allowed.count(True) == 5


def test_parallel_wrong_logins_over_http_get_exactly_the_limit(client):
    with ThreadPoolExecutor(max_workers=10) as pool:
        statuses = list(pool.map(
            lambda i: client.post("/api/auth/login", json={"email": ANALYST, "password": f"guess-{i}-xx"}).status_code,
            range(10),
        ))
    assert sorted(statuses) == [401] * 3 + [429] * 7  # conftest: 3 per account+client


def test_one_account_is_limited_across_ips():
    """Credential stuffing from many IPs: after 4x the per-client limit, the account itself is closed."""
    limiter = LoginRateLimiter(max_attempts=5, window_seconds=300)
    assert all(limiter.try_acquire("victim@x.io", f"10.0.0.{n}") for n in range(20))
    assert not limiter.try_acquire("victim@x.io", "10.0.1.1")


def test_strangers_cannot_lock_a_user_out_with_a_few_attempts():
    limiter = LoginRateLimiter(max_attempts=5, window_seconds=300)
    for _ in range(5):
        assert limiter.try_acquire("admin@x.io", "6.6.6.6")
    assert not limiter.try_acquire("admin@x.io", "6.6.6.6")  # the attacker's client is blocked...
    assert limiter.try_acquire("admin@x.io", "10.0.0.7")  # ...the real admin's is not


def lock_account_from_many_ips(app, email: str) -> None:
    """Strangers on enough IPs to exhaust the per-account limit (conftest: 3 per client, 12 per account)."""
    limiter = app.state.container.limiter
    for n in range(12):
        assert limiter.try_acquire(email, f"10.66.0.{n}")
    assert not limiter.try_acquire(email, "10.66.1.1")


def test_strangers_on_many_ips_cannot_lock_out_a_browser_that_logged_in_before(app):
    owner = TestClient(app)
    assert owner.post("/api/auth/login", json={"email": ANALYST, "password": PASSWORDS[ANALYST]}).status_code == 200
    assert owner.post("/api/auth/logout").status_code == 200  # the device cookie survives logout
    lock_account_from_many_ips(app, ANALYST)

    new_browser = TestClient(app)
    assert new_browser.post("/api/auth/login", json={"email": ANALYST, "password": PASSWORDS[ANALYST]}).status_code == 429
    assert owner.post("/api/auth/login", json={"email": ANALYST, "password": PASSWORDS[ANALYST]}).status_code == 200


def test_device_cookie_is_scoped_signed_and_rate_limited(app, settings):
    browser = TestClient(app)
    login = browser.post("/api/auth/login", json={"email": ADMIN, "password": PASSWORDS[ADMIN]})
    device = next(c for c in login.headers.get_list("set-cookie") if c.startswith(f"{settings.device_cookie_name}="))
    assert "HttpOnly" in device and "SameSite=strict" in device and "Path=/api/auth/login" in device
    assert ANALYST.split("@")[0] not in device and ADMIN.split("@")[0] not in device  # names no account

    # A device cookie is only valid for the account it was issued for...
    lock_account_from_many_ips(app, ANALYST)
    assert browser.post("/api/auth/login", json={"email": ANALYST, "password": PASSWORDS[ANALYST]}).status_code == 429
    # ...a forged or garbled one counts as none (and never breaks the request)...
    for forged in ("abc.def", "no-dot", "." * 3):
        stranger = TestClient(app, cookies={settings.device_cookie_name: forged})
        assert stranger.post("/api/auth/login", json={"email": ANALYST, "password": "nope-nope"}).status_code == 429
    # ...and a trusted device still gets only the per-client number of guesses.
    for _ in range(3):
        assert browser.post("/api/auth/login", json={"email": ADMIN, "password": "nope-nope"}).status_code == 401
    assert browser.post("/api/auth/login", json={"email": ADMIN, "password": PASSWORDS[ADMIN]}).status_code == 429


def test_device_cookie_signer():
    cookies = DeviceCookies(b"k" * 32)
    issued = cookies.issue("Admin@X.io")
    assert cookies.device_for(issued, "admin@x.io") == issued.split(".")[0]
    assert DeviceCookies(b"other-secret").device_for(issued, "admin@x.io") is None
    nonce = issued.split(".")[0]
    for bad in (None, "", issued + "0", f"{nonce}.é", "é.é", f"{nonce}."):
        assert cookies.device_for(bad, "admin@x.io") is None, bad
    assert cookies.device_for(issued, "someone-else@x.io") is None


def test_two_admins_demoting_each_other_at_once_leave_one_admin(admin, app):
    second = {"email": "admin2@penguwave.io", "password": "second-admin-pass", "role": "admin"}
    admin2_id = create_ready_user(app, admin, second)
    admin2 = TestClient(app)
    admin2.post("/api/auth/login", json={"email": second["email"], "password": second["password"]})

    # Hold both requests after they have read their target, so both decide at the same moment.
    barrier, original = threading.Barrier(2, timeout=10), UserService._get

    def synchronized_get(self, user_id):
        user = original(self, user_id)
        barrier.wait()
        return user

    UserService._get = synchronized_get
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(admin.patch, f"/api/users/{admin2_id}", json={"role": "viewer"})
            other = pool.submit(admin2.patch, "/api/users/usr-001", json={"role": "viewer"})
            statuses = sorted([first.result().status_code, other.result().status_code])
    finally:
        UserService._get = original

    assert statuses[0] == 200 and statuses[1] in (401, 403)
    with app.state.container.database.session() as db:
        admins = db.execute(text("SELECT count(*) FROM users WHERE role='ADMIN' AND status='ACTIVE'")).scalar()
    assert admins == 1


def test_each_admin_guard_blocks_on_its_own(app):
    """The single-statement guard has two checks; each must refuse a write by itself."""
    with app.state.container.database.session() as db:
        users = UserRepository(db)
        target = users.get("usr-003")
        # Actor is no admin (an analyst, or an admin demoted mid-request): nothing written.
        assert not users.update_guarded(target, "usr-002", {"status": UserStatus.ACTIVE}, keep_another_admin=False)
        # Demoting the only active admin: nothing written, even by an admin.
        only_admin = users.get("usr-001")
        assert not users.update_guarded(only_admin, "usr-001", {"role": Role.VIEWER}, keep_another_admin=True)
        assert not users.delete_guarded(only_admin, "usr-001", keep_another_admin=True)
        # Control: a valid change by an admin goes through.
        assert users.update_guarded(target, "usr-001", {"status": UserStatus.ACTIVE}, keep_another_admin=False)
    with app.state.container.database.session() as db:
        assert db.execute(text("SELECT role FROM users WHERE id='usr-001'")).scalar() == "ADMIN"


def test_plain_text_posts_like_html_forms_send_are_refused(admin):
    body = '{"email": "form@penguwave.io", "password": "form-password-1", "role": "admin"}'
    response = admin.post("/api/users", content=body, headers={"Content-Type": "text/plain"})
    assert response.status_code in (400, 415)
    assert "form@penguwave.io" not in admin.get("/api/users").text


def test_logging_in_again_ends_the_previous_session(admin, app):
    old_token = admin.cookies.get("pw_session")
    assert admin.post("/api/auth/login", json={"email": ADMIN, "password": PASSWORDS[ADMIN]}).status_code == 200
    stale = TestClient(app)
    stale.cookies.set("pw_session", old_token, path="/api")
    assert stale.get("/api/auth/me").status_code == 401
    assert admin.get("/api/auth/me").status_code == 200


def test_cookie_is_secure_by_default(tmp_path, seed_file):
    settings = Settings(
        _env_file=None,
        database_url=f"sqlite:///{tmp_path / 's.db'}",
        seed_demo_users=True,
        seed_users_file=seed_file,
    )
    with TestClient(create_app(settings)) as client:
        cookie = client.post("/api/auth/login", json={"email": ADMIN, "password": PASSWORDS[ADMIN]}).headers["set-cookie"]
    assert "Secure" in cookie and "HttpOnly" in cookie


def test_deleting_a_user_ends_their_live_session(admin, analyst):
    assert analyst.get("/api/events").status_code == 200
    assert admin.delete("/api/users/usr-002").status_code == 200
    assert analyst.get("/api/events").status_code == 401


def test_events_cannot_be_changed_by_anyone(admin):
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        for path in ("/api/events", "/api/events/evt-001"):
            response = admin.request(method, path, json={"severity": "LOW"})
            # 405 (the resource exists, the method doesn't), with the Allow header RFC 9110 requires.
            allowed = {method.strip() for method in response.headers.get("allow", "").split(",")}
            assert (response.status_code, allowed) == (405, {"GET", "HEAD"}), (method, path)
    assert admin.get("/api/events/evt-001").json()["severity"] == "HIGH"


def test_oversized_bodies_are_refused_before_being_read(client):
    huge = {"email": "a@b.io", "password": "x" * 100_000}
    assert client.post("/api/auth/login", json=huge).status_code == 413

    def chunks():  # no Content-Length: the size is only known while streaming
        for _ in range(40):
            yield b"x" * 1024

    streamed = client.post("/api/auth/login", content=chunks(), headers={"Content-Type": "application/json"})
    assert (streamed.status_code, streamed.json()) == (413, {"error": "Request body too large"})


def test_lists_are_paginated_with_a_total(admin):
    total = len(json.loads(Settings(_env_file=None).events_file.read_text()))
    page = admin.get("/api/events", params={"limit": 10, "offset": total - 5})
    assert len(page.json()) == 5 and page.headers["x-total-count"] == str(total)
    assert admin.get("/api/users", params={"limit": 2}).headers["x-total-count"] == "3"
    for params in ({"limit": 501}, {"limit": 0}, {"offset": -1}, {"sort": "password_hash"}):
        assert admin.get("/api/events", params=params).status_code == 400, params


def test_audit_log_records_outcome_of_every_user_change(admin, caplog):
    with caplog.at_level(logging.INFO, logger="penguwave.audit"):
        admin.patch("/api/users/usr-002", json={"role": "viewer"})
        admin.delete("/api/users/usr-001")  # refused: own account
        admin.patch("/api/users/usr-nope", json={"role": "viewer"})  # refused: unknown user
    lines = [r.getMessage() for r in caplog.records]
    assert any("user.update actor=usr-001 target=usr-002 role=viewer result=success" in line for line in lines)
    assert any("user.delete actor=usr-001 target=usr-001 result=rejected status=400" in line for line in lines)
    assert any("user.update actor=usr-001 target=usr-nope role=viewer result=rejected status=404" in line for line in lines)


def test_login_outcomes_are_audited_without_secrets(client, caplog):
    with caplog.at_level(logging.INFO, logger="penguwave.audit"):
        client.post("/api/auth/login", json={"email": ANALYST, "password": "wrong-password-9"})
        client.post("/api/auth/login", json={"email": ANALYST, "password": PASSWORDS[ANALYST]})
    text = caplog.text
    assert "login actor=analyst@penguwave.io ip=testclient result=rejected status=401" in text
    assert "login actor=analyst@penguwave.io ip=testclient result=success" in text
    assert "wrong-password-9" not in text and PASSWORDS[ANALYST] not in text and "argon2" not in text


def test_user_controlled_text_cannot_forge_audit_lines(admin, analyst, caplog):
    forged = "x result=success\x85 \x1b[2J\n2026-12-30 INFO penguwave.audit user.delete actor=usr-001 result=success"
    with caplog.at_level(logging.INFO, logger="penguwave.audit"):
        encoded = quote(forged, safe="")  # percent-encoded, as an attacker would send it
        analyst.delete(f"/api/users/{encoded}")  # denied: logged with the route template, not the URL
        admin.delete(f"/api/users/{encoded}")  # admin: the decoded ID reaches the audit entry
    for record in caplog.records:
        line = record.getMessage()
        assert not any(ch in line for ch in "\n\r\x85 \x1b"), line
        fields = [token for token in shlex.split(line) if token.startswith("result=")]
        assert len(fields) == 1, line  # quoted values can't add a second, forged result field
    assert any('request="DELETE /api/users/{user_id}"' in r.getMessage() for r in caplog.records)


def test_huge_offset_is_rejected_not_a_server_error(admin):
    assert admin.get("/api/users", params={"offset": 2**63}).status_code == 400


def test_demo_users_are_off_by_default_and_the_seed_file_is_validated(tmp_path):
    plain = Settings(_env_file=None, database_url=f"sqlite:///{tmp_path / 'a.db'}")
    with TestClient(create_app(plain)) as client:
        login = client.post("/api/auth/login", json={"email": ADMIN, "password": "anything-at-all"})
        assert login.status_code == 401
        with plain_db(client) as db:
            assert db.execute(text("SELECT count(*) FROM users")).scalar() == 0

    # The seed file is validated like any input: a plain password instead of an argon2id hash, an
    # unknown role or an extra field stops the app from starting, and nothing is written.
    for i, bad in enumerate((
        {"password_hash": "admin-test-password"},
        {"role": "root"},
        {"is_superuser": True},
    )):
        seed = write_seed_file(tmp_path / f"bad{i}.json", PASSWORDS, **{ADMIN: bad})
        broken = Settings(_env_file=None, database_url=f"sqlite:///{tmp_path / f'b{i}.db'}", seed_demo_users=True, seed_users_file=seed)
        try:
            with TestClient(create_app(broken)):
                raise AssertionError(f"startup should refuse a seed file with {bad}")
        except PydanticValidationError:
            pass


def test_the_committed_seed_file_matches_the_documented_demo_passwords():
    """data/seed_users.json holds only hashes; the README lists the passwords. They must agree, and
    the users must own the events in mock_events.json."""
    readme = (BACKEND_DIR.parent / "README.md").read_text()
    entries = json.loads(Settings(_env_file=None).seed_users_file.read_text())
    hasher = PasswordHasher()
    owners = {event["userId"] for event in json.loads(Settings(_env_file=None).events_file.read_text())}
    for entry in entries:
        password = DEMO_PASSWORDS[entry["email"]]
        assert f"`{password}`" in readme, f"README does not list the password for {entry['email']}"
        assert hasher.verify(entry["password_hash"], password), entry["email"]
        assert "password" not in {k for k in entry if k != "password_hash"} and entry["password_hash"].startswith("$argon2id$")
    assert {e["id"] for e in entries} == owners


def test_sessions_per_user_are_capped(app, client):
    for _ in range(14):
        client.post("/api/auth/login", json={"email": ANALYST, "password": PASSWORDS[ANALYST]})
        client.cookies.clear()  # a new "device" each time, so re-login revocation doesn't apply
    with app.state.container.database.session() as db:
        assert db.execute(text("SELECT count(*) FROM sessions WHERE user_id='usr-002'")).scalar() == 10


def test_trailing_slash_is_not_redirected_with_the_client_host(admin):
    response = admin.get("/api/events/", headers={"Host": "evil.example"}, follow_redirects=False)
    assert response.status_code == 404 and "location" not in response.headers


@sqlite_only
def test_database_file_is_readable_by_its_owner_only(settings, app):
    database_file = settings.database_url.removeprefix("sqlite:///")
    assert os.stat(database_file).st_mode & 0o777 == 0o600


@sqlite_only
def test_sqlite_wal_and_shm_files_are_owner_only_too(settings):
    """WAL mode writes recent pages (password hashes included) to -wal/-shm files, which SQLite
    creates with the database file's permissions. Under a usual umask they must still be 0600."""
    database_file = settings.database_url.removeprefix("sqlite:///")
    old_umask = os.umask(0o022)
    try:
        with TestClient(create_app(settings)) as client:  # lifespan: schema + seed
            assert client.post("/api/auth/login", json={"email": ADMIN, "password": PASSWORDS[ADMIN]}).status_code == 200
            for path in (database_file, f"{database_file}-wal", f"{database_file}-shm"):
                assert os.stat(path).st_mode & 0o777 == 0o600, path
    finally:
        os.umask(old_umask)


def test_racing_change_and_delete_of_one_user_never_return_500(admin, app):
    victim = admin.post("/api/users", json={"email": "racer@penguwave.io", "password": "racer-password-1", "role": "analyst"}).json()["id"]
    second = TestClient(app)
    second.cookies.update(admin.cookies)
    barrier, original = threading.Barrier(2, timeout=10), UserService._get

    def synchronized_get(self, user_id):
        user = original(self, user_id)
        barrier.wait()
        return user

    UserService._get = synchronized_get
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            patch = pool.submit(admin.patch, f"/api/users/{victim}", json={"role": "viewer"})
            delete = pool.submit(second.delete, f"/api/users/{victim}")
            statuses = sorted([patch.result().status_code, delete.result().status_code])
    finally:
        UserService._get = original
    assert statuses in ([200, 200], [200, 404]), statuses  # never 400 "last admin" or 500


def test_database_itself_refuses_unknown_roles_and_statuses(app):
    """Defence in depth: even raw SQL that bypasses the API can't store a role or status that doesn't exist."""
    for statement in (
        "UPDATE users SET role = 'OWNER' WHERE id = 'usr-002'",
        "UPDATE users SET status = 'GODMODE' WHERE id = 'usr-002'",
        "INSERT INTO users (id, email, password_hash, role, status, created_at)"
        " VALUES ('usr-x', 'x@x.io', 'h', 'ROOT', 'ACTIVE', '2026-01-01 00:00:00')",
    ):
        try:
            with app.state.container.database.session() as db:
                db.execute(text(statement))
            raise AssertionError(f"accepted: {statement}")
        except IntegrityError as exc:
            assert "check constraint" in str(exc).lower()  # SQLite and Postgres word it differently
    with app.state.container.database.session() as db:
        assert db.execute(text("SELECT role, status FROM users WHERE id = 'usr-002'")).one() == ("ANALYST", "ACTIVE")


def test_login_and_me_tell_the_app_the_idle_limit(client, settings):
    """The app's idle timer uses the server's limit, so both sign out at the same moment."""
    expected = str(settings.session_idle_minutes * 60)
    login = client.post("/api/auth/login", json={"email": ANALYST, "password": PASSWORDS[ANALYST]})
    assert login.headers["x-session-idle-seconds"] == expected
    assert client.get("/api/auth/me").headers["x-session-idle-seconds"] == expected
    assert client.get("/api/auth/session").status_code == 404  # no background-polling endpoint


def test_health_needs_no_session_and_no_database(client, app, monkeypatch):
    def no_db():
        raise AssertionError("health opened a database session")

    monkeypatch.setattr(app.state.container.database, "session", no_db)
    response = client.get("/api/health")
    assert (response.status_code, response.json()) == (200, {"status": "ok"})


