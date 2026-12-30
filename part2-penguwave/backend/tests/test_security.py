from tests.conftest import ADMIN, PASSWORDS


def test_cross_site_writes_are_rejected(admin):
    evil = {"Origin": "https://evil.example"}
    assert admin.post("/api/auth/logout", headers=evil).status_code == 403
    assert admin.delete("/api/users/usr-002", headers=evil).status_code == 403
    assert admin.delete("/api/users/usr-002", headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
    assert admin.get("/api/users").status_code == 200  # nothing above took effect
    assert len(admin.get("/api/users").json()) == 3


def test_same_origin_writes_are_allowed(client):
    response = client.post(
        "/api/auth/login",
        json={"email": ADMIN, "password": PASSWORDS[ADMIN]},
        headers={"Origin": "http://localhost:5173", "Sec-Fetch-Site": "same-origin"},
    )
    assert response.status_code == 200


def test_security_headers(admin):
    headers = admin.get("/api/events").headers
    assert headers["content-security-policy"] == "default-src 'none'; frame-ancestors 'none'"
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["cache-control"] == "no-store"
    assert headers["x-frame-options"] == "DENY"


def test_validation_errors_do_not_echo_submitted_values(client):
    response = client.post("/api/auth/login", json={"email": "not-an-email", "password": "s3cret-value"})
    assert response.status_code == 400
    assert set(response.json()) == {"error"}
    assert "s3cret-value" not in response.text


def test_no_cors_headers_are_granted(admin):
    response = admin.get("/api/events", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in response.headers


def test_docs_are_disabled_by_default(client):
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404
