# Part 2 — PenguWave: Secure Backend

The starter was a frontend-only React app for analysts: a login modal, an Events page and a Users
page. This part adds a **Python/FastAPI backend** (SQLite for local development, Postgres in Docker),
connects the frontend to it, and fixes the security problems in the starter code.

| Document | What's in it |
|---|---|
| This README | The four topics the assignment asks for: [how to run](#how-to-run), [authentication](#how-authentication-works), [authorization](#how-authorization-is-enforced), [secure production deployment](#how-we-would-deploy-this-securely-in-production) |
| **[`THREAT_THINKING.md`](THREAT_THINKING.md)** | **Task 1: threat thinking** (half a page): what could go wrong, what an attacker might try, what we protect against |
| [`DESIGN.md`](DESIGN.md) | Technology choices, backend structure, the full auth design, starter-code fixes, API changes, threats → protections → tests, security testing |
| [`docs/api_contract.md`](docs/api_contract.md) | The API contract given with the starter (our changes: [DESIGN.md](DESIGN.md#api-and-deviations-from-the-contract)) |

```
Browser ──▶ React SPA (same origin) ──/api──▶ FastAPI ──▶ SQLite or Postgres (users, sessions)
                                                 └──▶ data/mock_events.json (read once, in memory)
```

## How to run

### With Docker

Three containers: nginx serving the built app, the FastAPI backend, and Postgres. Only nginx is
published, on `127.0.0.1:8080`.

```bash
cd part2-penguwave && cp .env.example .env
```

In `.env`, set two things:
* `POSTGRES_PASSWORD`: any long random value.
* **Passwords of your choice** for the three demo users: `PENGUWAVE_SEED_ADMIN_PASSWORD`,
  `PENGUWAVE_SEED_ANALYST_PASSWORD` and `PENGUWAVE_SEED_VIEWER_PASSWORD`, 12+ characters each. The
  repo contains no passwords, so you pick these.

Then:

```bash
cd part2-penguwave && docker compose up --build
```

Open http://localhost:8080 and sign in as `admin@penguwave.io` (or `analyst@…`) with the password
you chose. The `viewer@…` account starts disabled; an admin can enable it. If you left a password
empty, it was generated: read it with `docker compose logs back`, and that user must choose a new one
at first sign-in.

Demo users are created only on an empty database. If you started once without passwords, reset the
database with `docker compose down -v`, then run `docker compose up --build` again. More on the
containers: [DESIGN.md](DESIGN.md#docker-setup-details-and-the-full-test-runs).

### Without Docker (development)

Requirements: Python 3.12+ and Node 20.19+. The backend runs on SQLite.

```bash
cd part2-penguwave/backend && python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt && cp .env.example .env && .venv/bin/python -m app
```

In a second terminal:

```bash
cd part2-penguwave/frontend && npm install && npm run dev
```

Open http://localhost:5173. The backend's `.env` turns on three demo users, and prints their
passwords once in its console. To choose them yourself, set `PENGUWAVE_SEED_*_PASSWORD` in `.env`.

| User | Role | Status | Owns events |
|---|---|---|---|
| `admin@penguwave.io` | admin | active | 21 |
| `analyst@penguwave.io` | analyst | active | 17 |
| `viewer@penguwave.io` | viewer | **disabled** (an admin can enable it) | 12 |

### Tests

```bash
cd part2-penguwave/backend && .venv/bin/pytest
```
```bash
cd part2-penguwave/frontend && npm test && npm run lint && npm run build
```
```bash
cd part2-penguwave/frontend && npm run test:e2e
```

That's 88 backend tests, 17 frontend unit tests, and 17 end-to-end tests in a real Chrome. The
backend suite also runs on Postgres, and a live attack script runs against a server
([DESIGN.md](DESIGN.md#docker-setup-details-and-the-full-test-runs)). Which test proves which
threat: [DESIGN.md](DESIGN.md#threats-protections-and-tests).

## How authentication works

Users sign in with their email and password. PenguWave keeps a **server-side session**, not a JWT:

1. **Login** (`POST /api/auth/login`): the password is checked against an **argon2id** hash.
   Unknown email, wrong password and disabled account all get the same error, in the same time, so
   nobody can learn which accounts exist. Login attempts are **rate-limited** (429), counted before
   the password check.
2. **Session:** on success, the server creates a random 256-bit token and stores only its SHA-256
   in the `sessions` table.
   * The browser gets the token as a cookie: `HttpOnly` (page scripts can't read it, so XSS can't
     steal it), `Secure`, `SameSite=Strict`.
   * Nothing goes in `localStorage`.
   * Every login gets a new token.
3. **Every request:** the server looks the session up and re-reads the user. It's rejected if the
   session is missing, past 8 hours, idle for 30 minutes, or the user is now disabled.
4. **Across pages:** the browser re-sends the cookie on every request. The app calls `/api/auth/me`
   on load to find out who is signed in, and shows only the login form until that succeeds. An idle
   timer signs out an unattended screen at the server's limit.
5. **Ending access:** logout, disabling or demoting a user, a password reset, or deleting the user
   deletes the session rows, so access ends **on the next request, on every device**.
6. **Passwords:** a user must replace any password an admin chose (new account or reset) before
   doing anything else. Changing your own password needs the current one, and ends your other
   sessions.

**Why sessions and not a JWT:** the portal's main need is cutting access off immediately. A JWT
stays valid until it expires, and whoever holds its signing key can mint an admin token. A
server-side session is deleted in one step, and there's no signing key to leak.

**CSRF:** cookies bring cross-site request forgery. Two layers stop it: the `SameSite=Strict`
cookie, and an Origin / `Sec-Fetch-Site` check on every write. CORS stays closed.

The full flow, the JWT comparison and the CSRF reasoning: [DESIGN.md](DESIGN.md#how-authentication-works-in-detail).

## How authorization is enforced

The server checks every rule on every request. The React route guard and hidden links are only for
the user's convenience; calling the API directly gets the same answer. All rules live in one class,
[`AccessPolicy`](backend/app/security/access_policy.py):

| Endpoint | admin | analyst / viewer | logged out |
|---|---|---|---|
| `GET /api/auth/me`, `POST /api/auth/logout`, `POST /api/auth/password` (own password) | ✔ | ✔ | 401 |
| `GET /api/events?q=&severity=&limit=&offset=` | all 50 | **only events with `userId` = their id** | 401 |
| `GET /api/events/{id}` | any | their own; someone else's → **404** | 401 |
| `GET/POST/PATCH/DELETE /api/users…`, `POST /api/users/{id}/password` (reset) | ✔ | **403** | 401 |

* **No access to other users' data:** the owner filter comes from the server, never from the
  client, and it's part of the event query itself. So search, paging and totals only ever cover
  the user's own events. Another user's event returns the same 404 as an ID that doesn't exist, so
  IDs can't be probed.
* **No unauthorized actions:** every `/api/users` route requires an admin. Request schemas accept
  only the expected fields and values, so nobody can set their own `role`, `status` or `id` by
  adding fields.
* **Safety rules:** admins can't change or delete their own account, and the last active admin
  can't be removed. That check and the write are one SQL statement, with the admin rows locked, so
  two admins can't demote each other at the same moment.
* **Changes apply at once:** a role or status change ends that user's sessions. Permissions are
  re-read from the database on every request, never cached.
* **Every login and user change is audit-logged** with its outcome, and so are refused admin
  requests.

**Assumption:** an event's `userId` is the user it's assigned to; the contract doesn't say. The
details, including races and what a disabled user still sees:
[DESIGN.md](DESIGN.md#how-authorization-is-enforced-in-detail).

## How we would deploy this securely in production

* **One origin behind TLS.** A reverse proxy or load balancer (nginx, ALB, Cloud Run + LB) serves the
  built SPA (`npm run build`) and forwards `/api` to the backend. It terminates TLS 1.2+, redirects
  HTTP to HTTPS and sets HSTS. Keep `PENGUWAVE_COOKIE_SECURE=true` (the default) and set
  `PENGUWAVE_ALLOWED_ORIGINS` to the real origin only, as a JSON list:
  `PENGUWAVE_ALLOWED_ORIGINS='["https://portal.example.com"]'`.
* **CSP on the SPA:** the build already carries a strict CSP `<meta>` (`default-src 'self';
  script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'`; see
  `vite.config.ts`). The proxy should also send it as a header, adding `frame-ancestors 'none'` (only
  valid as a header), plus `nosniff` and `Referrer-Policy`. `npm run preview` does exactly that.
  Verify after deploying that the `Secure` cookie is set and the CSP reports no violations.
* **Containers:** the [Docker setup](#with-docker) is the starting point: non-root
  images, read-only filesystems, only the web container published, the database on an internal
  network. In production the images go to a registry and run on a managed platform (ECS, Cloud Run,
  Kubernetes) behind a TLS load balancer.
* **Database:** managed Postgres (`PENGUWAVE_DATABASE_URL=postgresql+psycopg://…`) on a private
  network, encrypted at rest, with backups. Schema changes are **Alembic migrations**
  (`backend/app/migrations/`); the app applies them on startup, and a database created before
  migrations existed is stamped at the baseline (`0001`) and then upgraded. In production, run
  `alembic upgrade head` as a release step with a DDL-capable user, so the app's own DB user can keep
  only DML rights. (Locally, SQLite runs in WAL mode so reads never wait for a
  write. The database file is created owner-only, `0600`, before the first connection, so the
  `-wal`/`-shm` files SQLite creates next to it are `0600` too: they hold recent writes, hashes included.)
* **Secrets:** come from a secret manager, such as GCP Secret Manager or AWS Secrets Manager, never
  from files in the image. The demo seeder is off unless `PENGUWAVE_SEED_DEMO_USERS=true`: never set
  it in production (it would also print passwords to stdout, which is the log stream in a container).
  Create the first admin with a one-off command; it must change its password at first login. Rotate any secret that is ever exposed. The starter's
  hard-coded demo passwords remain in this repo's git history (the import commit). They work nowhere
  in this system, but rewrite history before publishing a real deployment's repo.
* **Runtime:** a small non-root container image with a read-only filesystem, running several
  workers behind the proxy. Start it with `python -m app`, not plain `uvicorn`: by default uvicorn
  trusts `X-Forwarded-For` from localhost, which lets clients fake their IP. Set
  `PENGUWAVE_FORWARDED_ALLOW_IPS` to the proxy's address only, and make the proxy append the real
  client IP (nginx: `$proxy_add_x_forwarded_for`). Cap request bodies at the proxy too (the app
  already refuses bodies over 16 KB).
* **Availability:** alerts must stay reachable during an incident, which is when traffic spikes.
  Share the login rate-limit counters through Redis so every instance enforces the same limits. Add
  per-IP request throttling at the proxy, and a WAF and DDoS protection sized to the exposure. The app
  already bounds request bodies, page sizes and concurrent argon2 work (4 at a time; 64 MiB each).
* **Identity:** require MFA/2FA, **admins first**: a stolen password passes every password check.
  Better, use SSO (OIDC/SAML) with the company's identity provider, which also makes offboarding a
  single switch. Also check new passwords against breached-password lists (HIBP k-anonymity API).
* **Audit logs and monitoring:** ship the `penguwave.audit` log to central storage (the SIEM),
  where only the security team can read it and nobody can edit it. Alert on login failure spikes,
  `authz.denied` bursts, and **any unexpected admin change** (`user.update … role=admin`, a new admin,
  a disabled admin). Run dependency and container scanning in CI (`pip-audit`, `npm audit`,
  Dependabot).
* **Supply chain:** the backend image installs from `requirements.lock` with `pip install
  --require-hashes` (every package, transitive ones included, pinned with its SHA-256), the frontend
  build uses `npm ci` (integrity hashes in `package-lock.json`), and all base images
  (`python:3.14-slim`, `node:22-alpine`, `nginx-unprivileged:1.27-alpine`, `postgres:17-alpine`) are
  pinned **by digest**. Updates are deliberate: regenerate the lock (command in `backend/Dockerfile`)
  or bump a digest, and let Dependabot/Renovate propose both.

## Additional hardening (beyond the brief)

On top of what the assignment asks for; most of it was added after a code review:

* **Lockout protection:** OWASP device cookies, so strangers can't lock out a browser that has
  signed in before.
* **Password lifecycle:** self-service password change, admin reset, and a forced change after any
  admin-chosen password.
* **Schema migrations:** Alembic, applied on startup; older databases are adopted.
* **Server-side search and paging** for events.
* **Supply chain:** hash-pinned Python dependencies, and Docker base images pinned by digest.
* **SQLite files** created owner-only (`0600`), so the password hashes aren't world-readable.
* **Containers:** non-root, read-only filesystems, and a database on an internal network only.

## Known limitations

* **The login rate limiter is in memory.** It resets on restart and isn't shared between servers
  (production: Redis).
* **No MFA, and no password reset by email.** A forgotten password needs an admin's reset.
* **Events come from a JSON file kept in memory,** searched by substring. A database would run the
  same owner-filtered query (`WHERE user_id = :owner`) with a text index.
