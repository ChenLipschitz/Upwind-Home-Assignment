from tests.conftest import PASSWORDS, VIEWER

NEW_USER = {"email": "new@penguwave.io", "password": "a-long-password", "role": "analyst"}


def test_non_admins_get_403_on_every_user_route(analyst):
    for method, path, body in [
        ("GET", "/api/users", None),
        ("POST", "/api/users", NEW_USER),
        ("PATCH", "/api/users/usr-002", {"role": "admin"}),  # self-promotion
        ("DELETE", "/api/users/usr-001", None),
    ]:
        response = analyst.request(method, path, json=body)
        assert response.status_code == 403, (method, path)
    assert analyst.get("/api/auth/me").json()["role"] == "analyst"


def test_responses_never_contain_passwords_or_hashes(admin):
    created = admin.post("/api/users", json=NEW_USER)
    listed = admin.get("/api/users")
    for text in (created.text, listed.text):
        # The only password-related field is the must-change flag: no password, no hash.
        assert '"password"' not in text and "password_hash" not in text and "argon2" not in text
        assert NEW_USER["password"] not in text


def test_admin_crud(admin, client):
    created = admin.post("/api/users", json=NEW_USER)
    assert created.status_code == 201
    user = created.json()
    assert user["id"].startswith("usr-") and user["status"] == "active"
    credentials = {"email": NEW_USER["email"], "password": NEW_USER["password"]}
    assert client.post("/api/auth/login", json=credentials).status_code == 200

    updated = admin.patch(f"/api/users/{user['id']}", json={"role": "viewer", "status": "disabled"}).json()
    assert (updated["role"], updated["status"]) == ("viewer", "disabled")
    assert client.get("/api/auth/me").status_code == 401  # disabling revoked their session

    assert admin.delete(f"/api/users/{user['id']}").json() == {"message": "User deleted"}
    assert admin.delete(f"/api/users/{user['id']}").status_code == 404
    assert admin.patch("/api/users/usr-nope", json={"role": "viewer"}).json() == {"error": "User not found"}


def test_duplicate_email_conflicts(admin):
    assert admin.post("/api/users", json=NEW_USER).status_code == 201
    duplicate = admin.post("/api/users", json=NEW_USER | {"email": NEW_USER["email"].upper()})
    assert duplicate.status_code == 409


def test_mass_assignment_and_invalid_values_are_rejected(admin):
    for body in [
        NEW_USER | {"status": "active", "id": "usr-001"},  # unknown fields on create
        NEW_USER | {"role": "superadmin"},
        NEW_USER | {"password": "short"},
        NEW_USER | {"email": "not-an-email"},
    ]:
        assert admin.post("/api/users", json=body).status_code == 400, body
    for body in [{"password": "a-new-long-password"}, {"email": "x@y.io"}, {}, {"status": "deleted"}]:
        assert admin.patch("/api/users/usr-002", json=body).status_code == 400, body


def test_admin_cannot_lock_themselves_out(admin):
    assert admin.patch("/api/users/usr-001", json={"role": "analyst"}).status_code == 400
    assert admin.patch("/api/users/usr-001", json={"status": "disabled"}).status_code == 400
    assert admin.delete("/api/users/usr-001").status_code == 400
    assert admin.get("/api/auth/me").json()["role"] == "admin"


def test_role_change_revokes_existing_sessions(admin, analyst):
    assert analyst.get("/api/events").status_code == 200
    admin.patch("/api/users/usr-002", json={"role": "viewer"})
    assert analyst.get("/api/events").status_code == 401  # must log in again to get the new role


def test_reenabled_user_can_log_in(admin, client):
    assert admin.patch("/api/users/usr-003", json={"status": "active"}).status_code == 200
    response = client.post("/api/auth/login", json={"email": VIEWER, "password": PASSWORDS[VIEWER]})
    assert response.status_code == 200
