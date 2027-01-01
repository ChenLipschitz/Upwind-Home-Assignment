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

In `.env`, set `POSTGRES_PASSWORD` to any long random value. Then:

```bash
cd part2-penguwave && docker compose up --build
```

Open http://localhost:8080 and sign in with a [demo user](#demo-users). More on the containers:
[DESIGN.md](DESIGN.md#docker-setup-details-and-the-full-test-runs).

### Without Docker (development)

Requirements: Python 3.12+ and Node 20.19+. The backend runs on SQLite.

```bash
cd part2-penguwave/backend && python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt && cp .env.example .env && .venv/bin/python -m app
```

In a second terminal:

```bash
cd part2-penguwave/frontend && npm install && npm run dev
```

Open http://localhost:5173 and sign in with a [demo user](#demo-users).

### Demo users

On the first start with an empty database, the backend creates these users from
[`data/seed_users.json`](data/seed_users.json). That file holds only their argon2id password hashes;
the passwords are here:

| Email | Password | Role | Status | Owns events |
|---|---|---|---|---|
| `admin@penguwave.io` | `PenguWave-Admin-1` | admin | active | 21 |
| `analyst@penguwave.io` | `PenguWave-Analyst-1` | analyst | active | 17 |
| `viewer@penguwave.io` | `PenguWave-Viewer-1` | viewer | **disabled** (an admin can enable it) | 12 |

These passwords are public, so they're for local testing only. Seeding runs only when
`PENGUWAVE_SEED_DEMO_USERS=true`: both `.env.example` files set it, and `docker-compose.yml` leaves
it off by default. Never turn it on in production. To start over with fresh demo users, reset the
database: `docker compose down -v` for Docker, or delete `backend/penguwave.db` for development.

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

This is what I would do to run it for real:

* **HTTPS only.** Put nginx (or a cloud load balancer) in front. It serves the built frontend,
  forwards `/api` to the backend, and redirects HTTP to HTTPS. Keep
  `PENGUWAVE_COOKIE_SECURE=true` and set `PENGUWAVE_ALLOWED_ORIGINS` to the real site only.
* **MFA.** On production I would add MFA for all users, admins first. Even better is login
  through the company SSO, so removing someone is done in one place.
* **Secrets.** Keep passwords and keys in a secret manager (AWS/GCP), not in files or the image.
  Never set `PENGUWAVE_SEED_DEMO_USERS=true` in production, the demo passwords are public.
* **Database.** Use a managed Postgres on a private network, with encryption and backups.
  Run the migrations (`alembic upgrade head`) as a separate release step.
* **Containers.** Use the Docker images from this repo (non-root, read-only), pushed to a registry
  and run on a managed platform. Start the backend with `python -m app` and set
  `PENGUWAVE_FORWARDED_ALLOW_IPS` to the proxy address, so users can't fake their IP.
* **Rate limiting.** Move the login rate limiter to Redis so all servers share it, and add
  request limits at the proxy.
* **Logs and alerts.** Send the audit log to a central place the team can't edit, and alert on
  many failed logins or any new admin.
* **Dependencies.** Keep the pinned versions, and run `pip-audit`, `npm audit` and Dependabot
  in CI.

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
