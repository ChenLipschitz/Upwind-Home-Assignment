"""Black-box security probe: attacks a *running* PenguWave backend over raw HTTP.

Run it against a throwaway instance, never your dev database (it creates users and locks accounts):

    rm -f /tmp/probe.db && PENGUWAVE_PORT=3002 PENGUWAVE_COOKIE_SECURE=true PENGUWAVE_SEED_DEMO_USERS=true \
      PENGUWAVE_DATABASE_URL=sqlite:////tmp/probe.db PENGUWAVE_LOGIN_MAX_ATTEMPTS=12 \
      PENGUWAVE_SEED_ADMIN_PASSWORD=probe-admin-password \
      PENGUWAVE_SEED_ANALYST_PASSWORD=probe-analyst-password \
      PENGUWAVE_SEED_VIEWER_PASSWORD=probe-viewer-password .venv/bin/python -m app &
    python3 scripts/security_probe.py /tmp/probe.db ../data/mock_events.json
"""

import http.client
import json
import re
import sqlite3
import statistics
import sys
import time

HOST, PORT = "127.0.0.1", 3002
DB = sys.argv[1]
PW = {"admin": "probe-admin-password", "analyst": "probe-analyst-password", "viewer": "probe-viewer-password"}
EVENTS = json.load(open(sys.argv[2]))
results: list[tuple[str, bool, str]] = []


def req(method, path, body=None, cookie=None, headers=None, raw=None, content_type="application/json"):
    conn = http.client.HTTPConnection(HOST, PORT, timeout=30)
    h = dict(headers or {})
    data = raw
    if body is not None:
        data = json.dumps(body).encode()
    if data is not None and content_type:
        h.setdefault("Content-Type", content_type)
    if cookie:
        h["Cookie"] = f"pw_session={cookie}"
    conn.request(method, path, body=data, headers=h)
    r = conn.getresponse()
    text = r.read().decode(errors="replace")
    hdrs = {k.lower(): v for k, v in r.getheaders()}
    hdrs["_set_cookie_all"] = r.headers.get_all("set-cookie") or []
    conn.close()
    try:
        js = json.loads(text)
    except ValueError:
        js = None
    return r.status, js, hdrs, text


def check(name, ok, detail=""):
    results.append((name, bool(ok), detail))


def login(role):
    s, js, h, _ = req("POST", "/api/auth/login", {"email": f"{role}@penguwave.io", "password": PW[role]})
    assert s == 200, (role, s, js)
    m = re.search(r"pw_session=([^;]+)", h["_set_cookie_all"][0])
    return m.group(1), h["_set_cookie_all"][0]


# ---------- Authentication ----------
admin, cookie_header = login("admin")
check("Cookie has HttpOnly", "HttpOnly" in cookie_header, cookie_header.split(";", 1)[1])
check("Cookie has Secure", "Secure" in cookie_header)
check("Cookie has SameSite=Strict", "samesite=strict" in cookie_header.lower())
check("Cookie scoped to Path=/api", "Path=/api" in cookie_header)
s, js, _, _ = req("POST", "/api/auth/login", {"email": "admin@penguwave.io", "password": PW["admin"]})
check("Login body contains no token", js and "token" not in json.dumps(js), json.dumps(js))
check("Token has >=256 bits (43+ urlsafe chars)", len(admin) >= 43, f"len={len(admin)}")
admin2, _ = login("admin")
check("New token per login (no fixation)", admin2 != admin)

con = sqlite3.connect(DB)
raw_db = open(DB, "rb").read()
check("Raw session token not stored in DB", admin.encode() not in raw_db)
hashes = [r[0] for r in con.execute("select password_hash from users")]
check("All passwords stored as argon2id", all(h.startswith("$argon2id$") for h in hashes))
check("No plaintext password in DB file", not any(p.encode() in raw_db for p in PW.values()))

for name, cookie in [("forged", "A" * 43), ("tampered", admin[:-1] + ("A" if admin[-1] != "A" else "B")), ("empty", "")]:
    s, js, _, _ = req("GET", "/api/auth/me", cookie=cookie or None)
    check(f"{name} session cookie -> 401", s == 401, str(s))
s, _, _, _ = req("GET", "/api/auth/me", headers={"Authorization": f"Bearer {admin}"})
check("Token in Bearer header is not accepted (cookie only)", s == 401, str(s))

# Timing-based user enumeration: existing (disabled viewer + wrong pw on analyst) vs unknown emails.
def t_login(email, password):
    t0 = time.perf_counter()
    s, js, _, _ = req("POST", "/api/auth/login", {"email": email, "password": password})
    return time.perf_counter() - t0, s, js

known = [t_login("viewer@penguwave.io", f"wrong-{i}") for i in range(8)]
unknown = [t_login(f"ghost{i}@penguwave.io", f"wrong-{i}") for i in range(8)]
mk, mu = statistics.median(t for t, *_ in known), statistics.median(t for t, *_ in unknown)
check("Same status+message for known vs unknown email", {(s, json.dumps(j)) for _, s, j in known + unknown} == {(401, '{"error": "Invalid email or password"}')})
check("No timing gap known vs unknown (<25%)", abs(mk - mu) / max(mk, mu) < 0.25, f"known={mk*1000:.1f}ms unknown={mu*1000:.1f}ms")

# Rate limiting, and that X-Forwarded-For can't be used to dodge it.
statuses = []
for i in range(14):
    s, *_ = req("POST", "/api/auth/login", {"email": "analyst@penguwave.io", "password": f"guess-{i}"},
                headers={"X-Forwarded-For": f"10.0.0.{i}", "X-Real-IP": f"10.0.0.{i}"})
    statuses.append(s)
check("Per-account lockout after 12 failures (429)", statuses[:12] == [401] * 12 and statuses[12:] == [429, 429], str(statuses))
s, *_ = req("POST", "/api/auth/login", {"email": "analyst@penguwave.io", "password": PW["analyst"]})
check("Locked account rejects even the correct password", s == 429, str(s))

# ---------- Session lifecycle ----------
req("POST", "/api/auth/logout", cookie=admin2)
s, *_ = req("GET", "/api/auth/me", cookie=admin2)
check("Token replay after logout -> 401", s == 401, str(s))

# ---------- CSRF / CORS ----------
for label, hdr in [("evil Origin", {"Origin": "https://evil.example"}), ("Origin: null", {"Origin": "null"}),
                   ("Sec-Fetch-Site cross-site", {"Sec-Fetch-Site": "cross-site"}),
                   ("look-alike Origin", {"Origin": "http://localhost:5173.evil.example"})]:
    s, *_ = req("POST", "/api/users", {"email": "csrf@x.io", "password": "csrf-password-123", "role": "admin"}, cookie=admin, headers=hdr)
    check(f"CSRF write with {label} -> 403", s == 403, str(s))
s, _, _, _ = req("POST", "/api/users", raw=b'{"email":"form@x.io","password":"form-password-123","role":"admin"}',
                 cookie=admin, content_type="text/plain")
check("text/plain 'simple request' body not parsed as JSON (HTML-form CSRF)", s in (400, 415, 422), str(s))
s, _, h, _ = req("OPTIONS", "/api/users", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "DELETE"})
check("CORS preflight from foreign origin not granted", "access-control-allow-origin" not in h, str(s))
s, _, h, _ = req("GET", "/api/events", cookie=admin, headers={"Origin": "https://evil.example"})
check("No ACAO header on credentialed GET", "access-control-allow-origin" not in h)

# ---------- Authorization ----------
req("PATCH", "/api/users/usr-003", {"status": "active"}, cookie=admin)  # enable viewer
for role, uid in [("viewer", "usr-003")]:
    tok, _ = login(role)
    s, js, *_ = req("GET", "/api/events", cookie=tok)
    own = {e["id"] for e in EVENTS if e["userId"] == uid}
    check(f"{role}: list = exactly own events", s == 200 and {e["id"] for e in js} == own, f"{len(js)} vs {len(own)}")
    leaks = [e["id"] for e in EVENTS if e["userId"] != uid and req("GET", f"/api/events/{e['id']}", cookie=tok)[0] != 404]
    check(f"{role}: every foreign event by id -> 404 ({sum(e['userId'] != uid for e in EVENTS)} tried)", not leaks, str(leaks))
    for m, p, b in [("GET", "/api/users", None), ("POST", "/api/users", {"email": "e@x.io", "password": "escalate-pass-1", "role": "admin"}),
                    ("PATCH", f"/api/users/{uid}", {"role": "admin"}), ("DELETE", "/api/users/usr-001", None)]:
        s, *_ = req(m, p, b, cookie=tok)
        check(f"{role}: {m} {p} -> 403", s == 403, str(s))
    viewer_tok = tok

# Server-side search stays inside the owner filter (the term matches other users' events too)
term = next(w for e in EVENTS for w in e["title"].split()
            if len(w) > 3 and len({x["userId"] for x in EVENTS if w.lower() in x["title"].lower()}) > 1)
s, js, h, _ = req("GET", f"/api/events?q={term}", cookie=viewer_tok)
foreign = [e["id"] for e in js or [] if e["userId"] != "usr-003"]
check(f"viewer: search '{term}' returns only own events", s == 200 and not foreign, f"{s} {foreign}")
own_total = sum(1 for e in EVENTS if e["userId"] == "usr-003"
                and any(term.lower() in e[f].lower() for f in ("title", "description", "assetHostname")))
check("viewer: search total counts only own events", h.get("x-total-count") == str(own_total), h.get("x-total-count"))
s, *_ = req("GET", "/api/events?q=" + "x" * 201, cookie=viewer_tok)
check("Oversized search term -> 400", s == 400, str(s))

# Password lifecycle: admin-chosen passwords must be replaced; only admins reset others'
s, *_ = req("POST", "/api/users/usr-002/password", {"password": "reset-by-viewer-1"}, cookie=viewer_tok)
check("viewer: reset someone's password -> 403", s == 403, str(s))
s, js, *_ = req("POST", "/api/users", {"email": "probe-new@penguwave.io", "password": "chosen-by-admin-1", "role": "admin"}, cookie=admin)
check("Admin-created user must change password", s == 201 and js["must_change_password"] is True, f"{s} {js}")
s, js, h, _ = req("POST", "/api/auth/login", {"email": "probe-new@penguwave.io", "password": "chosen-by-admin-1"})
new_tok = re.search(r"pw_session=([^;]+)", h["_set_cookie_all"][0]).group(1) if s == 200 else None
gated = [p for m, p in [("GET", "/api/events"), ("GET", "/api/users"), ("DELETE", "/api/users/usr-002")]
         if req(m, p, cookie=new_tok)[0] != 403]
check("Pending password change: data and admin routes -> 403", s == 200 and not gated, f"{s} {gated}")
s, *_ = req("POST", "/api/auth/password", {"current_password": "wrong-wrong-1", "new_password": "probe-own-password"}, cookie=new_tok)
check("Password change with wrong current password -> 400", s == 400, str(s))
s, js, *_ = req("POST", "/api/auth/password", {"current_password": "chosen-by-admin-1", "new_password": "probe-own-password"}, cookie=new_tok)
check("Password change clears the gate", s == 200 and req("GET", "/api/users", cookie=new_tok)[0] == 200, str(s))
s, *_ = req("POST", "/api/auth/password", {"current_password": "probe-own-password", "new_password": "x"}, cookie=new_tok)
check("Password change enforces the 12-character policy", s == 400, str(s))
new_id = next(u["id"] for u in req("GET", "/api/users", cookie=admin)[1] if u["email"] == "probe-new@penguwave.io")
s, js, _, text = req("POST", f"/api/users/{new_id}/password", {"password": "probe-temporary-1"}, cookie=admin)
check("Admin reset: forces a change, ends sessions, echoes no password",
      s == 200 and js["must_change_password"] is True and "probe-temporary-1" not in text
      and req("GET", "/api/auth/me", cookie=new_tok)[0] == 401, f"{s} {js}")
req("DELETE", f"/api/users/{new_id}", cookie=admin)

# Mass assignment / input validation
for body, label in [({"email": "m@x.io", "password": "mass-assign-pass", "role": "viewer", "id": "usr-001"}, "id"),
                    ({"email": "m@x.io", "password": "mass-assign-pass", "role": "viewer", "status": "disabled"}, "status"),
                    ({"email": "m@x.io", "password": "mass-assign-pass", "role": "viewer", "password_hash": "x"}, "password_hash"),
                    ({"email": "m@x.io", "password": "mass-assign-pass", "role": "superuser"}, "bad role"),
                    ({"email": "evil\r\nINJECTED@x.io", "password": "mass-assign-pass", "role": "viewer"}, "CRLF in email (log injection)"),
                    ({"email": "a" * 300 + "@x.io", "password": "mass-assign-pass", "role": "viewer"}, "oversized email"),
                    ({"email": "m@x.io", "password": "p" * 129, "role": "viewer"}, "password > 128"),
                    ({"email": "ADMIN@PENGUWAVE.IO", "password": "mass-assign-pass", "role": "viewer"}, "duplicate email (case)")]:
    s, js, *_ = req("POST", "/api/users", body, cookie=admin)
    check(f"Create rejects {label}", s in (400, 409), f"{s} {js}")
for body in [{"email": "new@x.io"}, {"password": "new-password-123"}, {"id": "usr-999"}]:
    s, *_ = req("PATCH", "/api/users/usr-002", body, cookie=admin)
    check(f"PATCH rejects {list(body)[0]}", s == 400, str(s))

# Disable revokes live sessions
req("PATCH", "/api/users/usr-003", {"status": "disabled"}, cookie=admin)
s, *_ = req("GET", "/api/events", cookie=viewer_tok)
check("Disabled user's live session revoked immediately", s == 401, str(s))
for m, p, b in [("PATCH", "/api/users/usr-001", {"role": "viewer"}), ("DELETE", "/api/users/usr-001", None)]:
    s, *_ = req(m, p, b, cookie=admin)
    check(f"Admin cannot {m} self", s == 400, str(s))

# ---------- Injection / traversal / robustness ----------
for path in ["/api/events/evt-001'%20OR%20'1'='1", "/api/events/..%2F..%2F..%2Fetc%2Fpasswd", "/api/events/%00",
             "/api/users/usr-001'%20OR%201=1--"]:
    m = "GET" if "events" in path else "DELETE"
    s, js, _, text = req(m, path, cookie=admin)
    check(f"{m} {path[:40]} -> 404, no leak", s == 404 and "Traceback" not in text and "sqlite" not in text.lower(), f"{s} {js}")
s, js, *_ = req("POST", "/api/auth/login", {"email": "admin@penguwave.io' --", "password": "x"})
check("SQLi in login email rejected", s in (400, 401), f"{s} {js}")
s, js, _, text = req("POST", "/api/auth/login", raw=b'{"email": "a@b.io", "password": ')
check("Malformed JSON -> 400 with generic error", s == 400 and "Traceback" not in text, f"{s} {js}")
s, js, _, text = req("POST", "/api/auth/login", raw=json.dumps({"email": "x", "password": "Sup3r-Secret!"}).encode())
check("Validation error does not echo the submitted password", s == 400 and "Sup3r-Secret" not in text, text)
big = json.dumps({"email": "a@b.io", "password": "x" * 5_000_000}).encode()  # 5 MB
t0 = time.perf_counter()
s, *_ = req("POST", "/api/auth/login", raw=big)
check("5 MB login body refused with 413 before being read", s == 413 and time.perf_counter() - t0 < 2, f"{s} {time.perf_counter()-t0:.2f}s")

# ---------- Hardening ----------
s, _, h, _ = req("GET", "/api/events", cookie=admin)
for k, v in [("content-security-policy", "default-src 'none'"), ("x-content-type-options", "nosniff"),
             ("x-frame-options", "DENY"), ("cache-control", "no-store"), ("referrer-policy", "no-referrer")]:
    check(f"Header {k}", v in h.get(k, ""), h.get(k, "missing"))
check("No server/framework banner", "x-powered-by" not in h and "server" not in h, h.get("server", ""))
for p in ["/docs", "/openapi.json", "/redoc"]:
    check(f"{p} disabled", req("GET", p)[0] == 404)
s, *_ = req("TRACE", "/api/events", cookie=admin)
check("TRACE not allowed", s in (403, 405), str(s))

width = max(len(n) for n, *_ in results)
for name, ok, detail in results:
    print(f"{'PASS' if ok else 'FAIL'}  {name:<{width}}  {detail if not ok or 'ms' in detail else ''}")
print(f"\n{sum(ok for _, ok, _ in results)}/{len(results)} passed")
sys.exit(0 if all(ok for _, ok, _ in results) else 1)
