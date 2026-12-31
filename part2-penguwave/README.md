# Part 2 — PenguWave: Secure Backend

The starter was a frontend-only React app for analysts: a login modal, an Events page and a Users
page. This part adds a **Python/FastAPI backend with SQLite**, connects the frontend to it, and fixes
the security problems in the starter code.

**The four topics the assignment asks for:**
[How to run](#how-to-run) ·
[How authentication works](#how-authentication-works) (incl. [why server-side sessions, not JWT](#why-server-side-sessions-not-jwt)) ·
[How authorization is enforced](#how-authorization-is-enforced) ·
[How we would deploy this securely in production](#how-we-would-deploy-this-securely-in-production)

* Threat thinking (Task 1): [`THREAT_MODEL.md`](THREAT_MODEL.md)
* Every threat → protection → code → tests, with status: [`THREAT_COVERAGE.md`](THREAT_COVERAGE.md)
* API contract given with the starter: [`docs/api_contract.md`](docs/api_contract.md), with our
  changes [listed below](#api-and-deviations-from-the-contract)

```
Browser ──▶ Vite dev server :5173 ──/api proxy──▶ FastAPI :3001 ──▶ SQLite (users, sessions)
 (React SPA, same origin)                            │
                                                     └──▶ data/mock_events.json (read once, in memory)
```

## How to run

### With Docker (three containers)

```
Browser ──▶ front :8080 (nginx: built React app + /api proxy, security headers)
                 │  internal network only
                 └──▶ back :3001 (FastAPI, non-root, read-only FS) ──▶ db :5432 (Postgres 17, volume pgdata)
```

```bash
cd part2-penguwave
cp .env.example .env        # set POSTGRES_PASSWORD (e.g. openssl rand -base64 24)
docker compose up --build   # then open http://localhost:8080
```

* Only **front** is published, on `127.0.0.1:8080`. **back** and **db** are reachable on the
  internal Docker network only.
* Demo users are off by default. To get them, set `PENGUWAVE_SEED_DEMO_USERS=true` and the three
  `PENGUWAVE_SEED_*_PASSWORD` values (12+ characters) in `.env`. A password you leave empty is
  generated and printed to `docker compose logs back`, where the log keeps it, and that user must
  replace it at first login.
* The backend applies the database migrations on every start. A `pgdata` volume from before
  migrations existed is adopted (stamped at the baseline) and upgraded in place; no data is lost.
* nginx overwrites `X-Forwarded-For` with the real client address, and the backend trusts that
  header only from nginx's fixed address (`172.28.0.10`). So login limits and audit logs see the real
  client, and nobody can fake an IP.
* Data lives in the `pgdata` volume and survives `docker compose down` / `up`
  (`docker compose down -v` deletes it).
* The compose file uses plain http on localhost (`PENGUWAVE_COOKIE_SECURE=false`). In production,
  put TLS in front and remove that line (see [production](#how-we-would-deploy-this-securely-in-production)).

### Without Docker (development)

Requirements: Python 3.12+ and Node 20.19+ (Vite 7). This runs the backend on SQLite.

```bash
cd part2-penguwave/backend
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
cp .env.example .env        # local dev: plain-http cookie, demo users on
.venv/bin/python -m app      # serves on 127.0.0.1:3001
```

On the first start the backend creates `penguwave.db` and, because `.env` sets
`PENGUWAVE_SEED_DEMO_USERS=true`, three demo users. Their passwords are **printed once** in the
console. To choose them yourself, set `PENGUWAVE_SEED_*_PASSWORD` (12+ characters) in `.env`. No
password is stored in the repository, and without that setting (the default) no demo user is ever
created.

| User | Role | Status | Owns events |
|---|---|---|---|
| `admin@penguwave.io` (`usr-001`) | admin | active | 21 |
| `analyst@penguwave.io` (`usr-002`) | analyst | active | 17 |
| `viewer@penguwave.io` (`usr-003`) | viewer | **disabled** (an admin can enable it) | 12 |

In a second terminal:

```bash
cd part2-penguwave/frontend
npm install
npm run dev                 # http://localhost:5173
```

Run the tests (88 backend tests; 17 frontend unit tests, lint and type-check):

```bash
cd part2-penguwave/backend && .venv/bin/pytest
```
```bash
cd part2-penguwave/frontend && npm test && npm run lint && npm run build
```

The backend suite also runs against Postgres, the database the Docker setup uses (3 SQLite-only tests
are skipped):

```bash
docker run -d --rm --name pw-test-pg -p 127.0.0.1:55432:5432 -e POSTGRES_USER=pw -e POSTGRES_PASSWORD=pw -e POSTGRES_DB=pw postgres:17-alpine
```
```bash
cd part2-penguwave/backend && PENGUWAVE_TEST_DATABASE_URL=postgresql+psycopg://pw:pw@127.0.0.1:55432/pw .venv/bin/pytest
```

End-to-end, in a real Chrome against the production build and a throwaway backend (ports 3101 and
4199; your dev servers are not touched):

```bash
cd part2-penguwave/frontend && npm run test:e2e
```

`backend/tests/test_threat_plan.py` has one test per row of the
[test plan](THREAT_COVERAGE.md#7-test-plan), each quoting the row it proves. Where each threat is
tested, and what was found in review, is in [THREAT_COVERAGE.md](THREAT_COVERAGE.md).

## Technology choices, and why

| Choice | Why | Not chosen |
|---|---|---|
| **Python + FastAPI** | Pydantic validates every request at the edge: wrong types, unknown fields and bad enum values are rejected before our code runs. That blocks mass assignment by default. `Depends` gives one place to enforce authentication. The code is easy to read for engineers who aren't security specialists. | Express: validation is manual and easy to forget. Go: more boilerplate for the same result. |
| **SQLite** | "Persistent" is the requirement. SQLite is ACID, survives restarts, ships with Python and needs no server. An internal analyst portal has very few concurrent writes. | A JSON file has no transactions and can corrupt on concurrent writes. Postgres is the [production](#how-we-would-deploy-this-securely-in-production) choice. |
| **SQLAlchemy 2 ORM** | Every query is parameterised, so SQL injection isn't possible by construction. The database is just a URL: moving to Postgres means changing `PENGUWAVE_DATABASE_URL` and installing its driver (`psycopg`), not changing code. | Raw `sqlite3`: hand-written SQL and tied to one database. |
| **argon2id** (`argon2-cffi`) | OWASP's first choice for password storage. It is salted and memory-hard, so GPU cracking is slow. `needs_rehash` upgrades old hashes on the next login. | bcrypt: truncates passwords at 72 bytes. SHA-*: fast, so it's easy to brute force. |
| **Server-side sessions in an HttpOnly cookie** | Logout, disabling a user and role changes **take effect immediately**: we delete the session rows. JavaScript, and so any XSS, can't read the cookie. The DB holds only SHA-256(token), so a stolen DB backup has no usable sessions. No signing secret exists to leak. [Full comparison with JWT](#why-server-side-sessions-not-jwt). | A JWT, in `localStorage` as the starter did or even in a cookie: it can't be revoked before it expires, and its signing key is a single point of failure. |
| **Events read from the JSON file** | The data is read-only. We validate it once at startup and keep it in memory as a list plus an id→event map. Behind an `EventRepository` interface, so a database or SIEM source can replace it later. | Copying it into SQLite: more code for no gain. |
| **Same-origin `/api` through a proxy** (Vite in dev, reverse proxy in prod) | The browser sees one origin. The `SameSite=Strict` cookie just works and **CORS stays closed**. | Cross-origin CORS with credentials: more configuration and a larger attack surface. |
| **pytest + FastAPI `TestClient`**, **Vitest + Testing Library**, **Playwright** | Every authorization rule is tested over real HTTP against a fresh database; React tests prove hostile event text renders as text; Playwright drives real Chrome through every role and attack. | — |

## Backend design (OOP, layered)

Each layer depends only on the one below it, and every object gets its collaborators through the
constructor. That makes each class easy to test alone and the data flow easy to follow:
`router → service → repository → database`.

```
backend/app/
  main.py               create_app(): builds the Container, registers middleware, error handlers, routers
  config.py             Settings: every option, from PENGUWAVE_* env vars
  container.py          Container: long-lived objects (Database, EventRepository, AccessPolicy,
                        PasswordHasher, LoginRateLimiter), built once per app
  database.py           Database: engine + one transaction per request (commit, or roll back on error);
                        on startup, applies the Alembic migrations (adopting databases made before them)
  migrations/           Alembic: env.py + versions/ (0001 initial schema, 0002 must_change_password)
  domain/
    enums.py            Role, UserStatus, Severity
    models.py           ORM tables: User (with must_change_password), Session (token hash, idle/absolute expiry)
    schemas.py          API shapes. Requests forbid unknown fields; UserOut has no password field
    errors.py           AppError → ValidationError 400, AuthenticationError 401, ForbiddenError 403,
                        NotFoundError 404, ConflictError 409, RateLimitedError 429
  repositories/         Data access. The one exception on purpose: user_repository runs the admin
                        guards inside its UPDATE/DELETE, so check and write are one atomic statement
                        (UserService decides which guards apply)
    user_repository.py, session_repository.py
    event_repository.py EventRepository (abstract, find(EventFilter) with the owner filter in the
                        query) + InMemoryEventRepository + JsonEventRepository
  services/             Business logic, no HTTP
    auth_service.py     AuthService: login / authenticate / change own password / logout
    user_service.py     UserService: CRUD, password reset + "don't lock yourself out" rules
    event_service.py    EventService: what a user may see
    password_hasher.py  PasswordHasher (argon2id, dummy hash for constant time, capped concurrency)
    rate_limiter.py     LoginRateLimiter (atomic sliding window per account+client, account, client,
                        or per device for a browser with a device cookie)
    audit_log.py        AuditLog: who changed which account, when, and whether it succeeded
  security/
    access_policy.py    AccessPolicy: all authorization rules in one class
    device_cookie.py    DeviceCookies: signed per-account cookie that exempts known browsers from lockout
  api/
    dependencies.py     Builds request-scoped services; get_signed_in_user, get_current_user (refuses a
                        pending password change); require_admin
    *_router.py         Thin HTTP layer: parse → call service → return schema
    error_handlers.py   Every error becomes {"error": "..."}; no stack traces or echoed input
    middleware.py       SecurityHeadersMiddleware, OriginCheckMiddleware (CSRF),
                        BodySizeLimitMiddleware (413 over 16 KB)
  seed.py               Seeder: demo users on an empty DB, only if PENGUWAVE_SEED_DEMO_USERS=true
```

Frontend: the `ApiClient` class (`src/api.ts`) is the only code that talks to the server.
`AuthProvider` / `useAuth` hold who is logged in, `useIdleSignOut` runs the idle timer, and
`RequireAdmin` sends non-admins from `/users` to `/events` with the note *"Access forbidden: user
management is for admins only."*

## How authentication works

PenguWave authenticates users with a **server-side session**, not a JWT. At login the server creates
a random token, stores only its SHA-256 hash in the `sessions` table, and gives the browser the token
in an `HttpOnly`, `Secure`, `SameSite=Strict` cookie. Every request is checked against that table, so
the server can end any session instantly and there is no signing secret to protect.

### Why server-side sessions, not JWT

The contract suggests a bearer token, and a JWT is the common way to build one. We chose an opaque
token backed by a server-side session instead, because PenguWave's main security need is **cutting
access off immediately**:

| | JWT (signed token) | Server-side session (ours) |
|---|---|---|
| What the token is | Signed data (user ID, role, expiry) that the server trusts because of its signature | 32 random bytes that mean nothing on their own; valid only while their SHA-256 is in the `sessions` table |
| Logout, disable, demote, delete | The token stays valid until it expires, unless you add a denylist (server state again) or very short tokens plus refresh tokens | The session rows are deleted, and access ends **on the next request, on every device** |
| Secret to protect | Yes: whoever has the signing key can mint a token for any user, admin included. A leaked or default key is a total compromise | **None**: there is nothing to sign, so nothing to leak or forget to set |
| Stolen database backup | — | Only token hashes, which can't be used as cookies |
| Where it shines | Many services verifying tokens without a shared store; tokens issued by an identity provider for other apps (OAuth2/OIDC) | One application that owns its users, like this portal |
| Cost | No lookup per request | One indexed lookup per request, which we do anyway to re-read the user's current role |

This is the model the [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
describes for web applications. It also stays the right base with SSO: the company's identity
provider (OIDC) authenticates the user, then the app creates its own short server-side session, as it
does today.

### Login and session flow

1. `POST /api/auth/login {email, password}`. The email is lower-cased. The attempt is counted
   **before** the password is checked, in one locked step, so parallel guesses can't all slip past the
   limit. Over a limit, the answer is **429** and no password check runs. Limits, per 5 minutes:
   5 per account from one client, 20 per account in total, 20 per client. So a stranger can't lock a
   real user (or the last admin) out with a handful of bad attempts. A successful login clears that
   account's counters and gives back its slot in the client's counter. It also sets a **device
   cookie** (OWASP pattern: HttpOnly, path `/api/auth/login`, signed for that account, kept on
   logout). A browser presenting one gets its own limit of 5 and skips the per-account counter, so
   strangers on many IPs who exhaust the account's 20 still can't lock out its owner. Set
   `PENGUWAVE_DEVICE_COOKIE_SECRET` to keep device cookies valid across restarts.
2. The password is checked with argon2id. Unknown email, wrong password and disabled account all get
   the same `401 Invalid email or password` and take the same time, so nobody can learn which accounts
   exist.
3. On success the server creates a 256-bit random token with `secrets.token_urlsafe(32)` and stores
   **only its SHA-256** in `sessions`, with an 8-hour absolute expiry. Expired and idle sessions are
   cleaned up at the same time. Every login gets a new token, so session fixation isn't possible, and
   logging in again ends the browser's previous session. A user keeps at most 10 sessions; the oldest
   end first.
4. The token goes back **only** as a cookie: `pw_session; HttpOnly; Secure; SameSite=Strict;
   Path=/api`. The JSON body contains just the user. Nothing goes in `localStorage`.
5. On every request, `get_current_user` hashes the cookie and looks the session up. It rejects the
   request if the session doesn't exist, is past its absolute expiry, has been idle over 30 minutes,
   or belongs to a user who is now disabled. A rejected session row is deleted. The check is its own
   short transaction, so that deletion, and the refreshed `last_seen_at` (at most once a minute), are
   saved even if the request itself then fails.
6. Staying logged in across pages and reloads works because the browser re-sends the cookie. On load
   the SPA calls `/api/auth/me` to find out who it is. Any 401 shows the login form again (it can't
   be dismissed), with *"Your session has ended. Please sign in again."* if the user was signed in.
   So events don't stay on an unattended screen, the app runs an **idle timer** with no background
   polling. The server announces its idle limit (`X-Session-Idle-Seconds` on login and `/me`), and
   the app watches the user's own clicks, keys and scrolling locally. A minute before the limit it
   shows *"You will be signed out in a minute…"*; at the limit it ends the session on the server,
   clears the screen and says why. While the user is active but the app hasn't called the server
   for 5 minutes, it sends one `/me` so the server's idle clock agrees; an idle tab sends nothing.
   When the user returns to the tab, one `/me` (at most once a minute) catches a session the server
   ended meanwhile, for example a user an admin disabled.
7. **Passwords an admin chose must be replaced.** A user an admin created, or whose password an admin
   reset, has `must_change_password` set: until they choose their own with
   `POST /api/auth/password {current_password, new_password}`, every route except `/me`, `/logout`
   and that one answers **403** *"Change your password to continue"*, and the app shows only the
   change form. Any user can change their password from the **Change password** page. The change
   needs the current password (wrong → 400; guesses count against the login limits, so a stolen
   session can't be used to brute-force it), and it ends **every other session** of that user while
   keeping this one. Demo users with *generated* (printed) passwords must change them too.
8. `POST /api/auth/logout` deletes the session row and clears the cookie. A copied token stops
   working right away; our tests check this. The UI only shows "signed out" once the server has
   confirmed; if the request fails it says so and stays signed in, so a reload can't silently bring
   the session back.

### CSRF protection

Choosing cookies over the contract's bearer tokens makes revocation simple but brings CSRF,
so there are two layers:
1. `SameSite=Strict`: the browser doesn't send the cookie on cross-site requests.
2. `OriginCheckMiddleware` rejects any write (POST/PATCH/DELETE) whose `Origin` is not in
   `PENGUWAVE_ALLOWED_ORIGINS` (including `null` and look-alike hosts) or whose `Sec-Fetch-Site` is
   `cross-site`.

CORS is closed, so another site can't send JSON with custom headers, and the bodies an HTML form
can send (form-encoded or `text/plain`) fail our JSON schemas. A Playwright test serves an attacker
page on another port of localhost (same site, so the browser *does* send the cookie) and checks that
the server's Origin check alone refuses the attack; it fails if that check is removed. Together these
cover what a CSRF token would, so we chose not to add one. Add one (double-submit cookie) if the app
must support browsers without `SameSite` or `Origin`, or ever moves to a cross-site deployment.

## How authorization is enforced

The server enforces every rule on every request. The React route guard and hidden links are only for
UX; calling the API directly gets the same answer. Rules live in
[`AccessPolicy`](backend/app/security/access_policy.py):

| Endpoint | admin | analyst / viewer | logged out |
|---|---|---|---|
| `GET /api/health` (container healthcheck, no session, no DB) | ✔ | ✔ | ✔ |
| `GET /api/auth/me`, `POST /api/auth/logout`, `POST /api/auth/password` (own password) | ✔ | ✔ | 401 |
| `GET /api/events?q=&severity=&limit=&offset=` | all 50 | **only events with `userId` = their id** (search and totals too) | 401 |
| `GET /api/events/{id}` | any | their own; someone else's → **404** | 401 |
| `GET/POST/PATCH/DELETE /api/users…`, `POST /api/users/{id}/password` (reset) | ✔ | **403** | 401 |
| any route but `/me`, `/logout`, `/password`, while `must_change_password` | 403 | 403 | 401 |

* **No access to other users' data:** the event list is filtered on the server by owner, **inside the
  repository query** (`EventFilter.owner_id`, taken from `AccessPolicy.event_owner_filter`, never from
  the client). Search, severity, paging and `X-Total-Count` all run within that filter, so a search
  can't reveal how many of someone else's events match. Asking for
  another user's event by ID returns the same 404 as an ID that doesn't exist, so IDs can't be
  probed. The users API is admin-only.
* **No unauthorized actions:** the `AdminUser` dependency guards every `/api/users` route. Request
  schemas accept only `email/password/role` on create and `role/status` on update. Unknown fields,
  roles outside `admin|analyst|viewer` and statuses outside `active|disabled` get 400. Nobody can set
  their own `id` or `status`, or change their password hash.
* **Safety rules in `UserService`:** an admin can't change, reset or delete their own account (they
  use **Change password** like everyone), and the last active admin can't be removed. A changed role
  or status, a password reset, or a deletion **ends every session of that user on every device**, so
  the change applies on their very next request. A reset sets a temporary password the user must
  replace at their next login: the way to recover a leaked or forgotten password without deleting
  the account.
* **What a disabled user still sees:** disabling, demoting or deleting a user ends all their
  sessions immediately, and their next request gets 401. A page they already have open keeps what it
  had loaded until then; data that was already displayed can't be taken back. The idle timer, the
  check when they return to the tab, and any next click clear it and show the login form with
  *"Your session has ended. Please sign in again."* For an instant on-screen sign-out, a server push
  (Server-Sent Events) could be added; with several servers it would need Redis pub/sub. We left it
  out on purpose: it would only hide data the user had already seen, at the cost of long-lived
  connections and extra infrastructure.
* **No races:** the "last active admin" check, the "actor is still an admin" check and the write are
  **one SQL statement**, and before it the active admin rows are locked (`SELECT … FOR UPDATE`). Two
  admins demoting each other at the same moment leave one admin, and a request from an admin demoted
  mid-flight is refused (403). The lock matters on Postgres: there, two transactions can change
  *different* rows at once, and without it the race test left zero admins in 10 of 10 runs. (SQLite
  allows one writer at a time, so there it is a no-op.)
* **Permissions are re-read on every request:** the session lookup loads the user row each time;
  nothing caches a role.
* **Event data can't be changed:** the API has no event write routes, so POST/PUT/PATCH/DELETE get
  **405 Method Not Allowed** with `Allow: GET, HEAD` (the resource exists, the method doesn't; RFC 9110
  requires the `Allow` header), and events are frozen in memory.
* **The database enforces the values too:** `CHECK` constraints on `users.role` and `users.status`
  refuse anything outside `admin|analyst|viewer` and `active|disabled`, even from raw SQL that
  bypasses the API (a bug, a manual fix). Defence in depth behind the request schemas.
* **Audit log** (`penguwave.audit`): every login and user change is one line with actor, target,
  values and **result** (`success`, or `rejected status=… reason=…`, or `error`). It is written after
  the transaction commits, so `success` means the change is really saved. Denied admin requests
  (`admin_route actor=usr-002 … request="PATCH /api/users/{user_id}" result=denied`) and reads of
  other users' events (`event.read … result=denied`) are logged too. Any value with unusual
  characters is JSON-quoted, so a crafted email or ID can't forge a line or a field. Passwords,
  hashes and tokens are never logged; the database engine hides SQL parameters even in error
  tracebacks.

**Assumption to confirm: what `userId` means.** The contract doesn't say. We treat an event's
`userId` as **the user it is assigned to**. If it actually names the person involved in the incident,
access needs a separate `assigneeId` field. `AccessPolicy.can_view_event` is the only place to change.

## Starter-code issues found and fixed

| # | Issue in the starter | Risk | Fix |
|---|---|---|---|
| 1 | Event description rendered with `el.innerHTML` | Stored XSS from attacker-written event text | Rendered as plain text |
| 2 | Search term shown through `dangerouslySetInnerHTML` | DOM XSS | Plain JSX |
| 3 | Plaintext passwords hard-coded in `UsersPage.tsx` and shown in a "Password" column | Credential leak | Data comes from the API, which never returns passwords; column removed |
| 4 | Committed `dist/` bundle contains those passwords; no `.gitignore` | Secrets in git | `dist/` dropped and git-ignored |
| 5 | `console.log` of the email and password on login | Credentials in logs and devtools | Removed |
| 6 | Token stored in `localStorage`; `"undefined"` saved when login fails | Token theft through XSS; broken state | HttpOnly cookie; JavaScript never handles a token |
| 7 | Modal closed and the app opened whatever the login result; modal could be dismissed | Unauthenticated users see protected pages | The app renders only the login form until `/me` succeeds; errors are shown |
| 8 | Users page had no role check (`// TODO`) and there were no route guards | Broken access control | Enforced by the server (403) and mirrored in the UI |
| 9 | `User` type had a `password` field | Hashes could reach the client | Field removed; the API schema has no password field |
| 10 | New-user password input was `type="text"` | Shoulder surfing, browser autofill history | `type="password"`, `autocomplete="new-password"`, 12-character minimum |
| 11 | Events loaded straight from the bundled JSON | No authentication or ownership checks | Loaded from `/api/events`, filtered on the server |

## API and deviations from the contract

Endpoints and response shapes follow `docs/api_contract.md`. Where we changed something, it was on
purpose:

| Contract | What we do | Why |
|---|---|---|
| Login returns `{token, user}`; requests use a `Bearer` token | Login returns `{user}` and sets an HttpOnly cookie | Scripts never see the token, sessions can be revoked at once, and there is no signing key to leak ([why not JWT](#why-server-side-sessions-not-jwt)) |
| `GET /api/events/:id` | Another user's event gives **404**, not 403 | Doesn't confirm that the ID exists |
| `POST /api/users` validation | **409** for a duplicate email; **400** for bad or unknown fields | Clear, distinct errors |
| — | **429** after repeated failed logins | Brute-force protection |
| — | `GET /api/events?severity=HIGH&q=ssh` | Server-side filter and search (title, description, asset hostname; `q` ≤ 200 characters) inside the owner filter |
| — | `POST /api/auth/password`, `POST /api/users/{id}/password`; `must_change_password` on users | Self-service change and admin reset ([login flow](#login-and-session-flow), step 7) |
| Pagination "not required" | `?limit=` (1–500, default 100) and `?offset=` (up to 1,000,000) on `/api/events` and `/api/users`; total in `X-Total-Count`. Unknown query parameters → 400 | Bounded responses; nothing user-controlled reaches a sort or query |
| — | No `/path/` → `/path` redirects (404 instead) | Redirects would echo the client's `Host` header |
| — | **413** for request bodies over 16 KB (declared or streamed) | Bounds memory per request |
| — | Login and `/me` send `X-Session-Idle-Seconds` | The app's idle timer signs out at the same moment the server would |
| Base URL `http://localhost:3001` | The browser calls same-origin `/api`; Vite proxies it to `:3001` | No CORS needed |

Every error uses `{"error": "..."}`. Validation errors name the field and reason but never repeat the
submitted value, which could be a password. Interactive docs at `/docs` are off unless
`PENGUWAVE_ENABLE_DOCS=true`.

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
* **Containers:** the [Docker setup](#with-docker-three-containers) is the starting point: non-root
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

## Security testing done

| Check | Tool | Result |
|---|---|---|
| Backend: every row of the [test plan](THREAT_COVERAGE.md#7-test-plan), authentication, authorization, CSRF, headers, persistence, races, limits, audit outcomes and escaping, a forced database error | `pytest` (SQLite, and Postgres with 3 SQLite-only tests skipped) | 88 / 88 pass |
| Frontend: hostile event text renders as text; logout only on server confirmation; a 401 signs out with an explanation, a stale 401 from a previous session doesn't; idle timer warns, signs out at the limit, stays quiet while idle, throttles keep-alives; non-admins are redirected from `/users`; a pending password change shows only the change form; the new passwords must match; search and severity go to the server (debounced) | Vitest + Testing Library | 17 / 17 pass |
| End-to-end in Chrome against the production build: every role, user management, two-device demotion, a disabled user signed out as soon as they return to the tab, a real idle sign-out after the limit with no background requests, CSRF from same-site and cross-site attacker pages, lockout, CSP, headers, body limit, forced password change for admin-created users, admin reset, own change signing out other devices | Playwright | 17 / 17 pass |
| **Mutation checks:** protections deliberately removed one at a time (Origin check, unknown-field rejection, event ownership, each admin guard, session revocation, the limiter's lock, the stale-401 guard, text-only rendering) | the suites above | every mutation makes a test fail |
| Live attack run against a running server (`backend/scripts/security_probe.py`) | Python script, raw HTTP | 74 / 74 pass |
| Dependency and code scans | `pip-audit`, `bandit`, `npm audit --omit=dev` | no findings |
| Independent reviews: 4 reviewers mapping the threat document to the code, then 5 reviewers on correctness, security, frontend, tests and docs | review | every confirmed finding fixed; list in [THREAT_COVERAGE.md](THREAT_COVERAGE.md#5-bugs-found-during-review-all-fixed) |

## Known limitations

* The rate limiter is in memory: it resets on restart and isn't shared between processes (see
  production notes). An attacker with 4 or more IPs can still lock a known account for 5 minutes, the
  usual trade-off of account lockouts; MFA removes the need for tight limits.
* Ownership is the only rule for events (`event.userId`), so analyst and viewer currently have the
  same rights: each sees their own events. All event actions are read-only, so the viewer role has
  nothing extra to restrict yet.
* No MFA, and no password reset by email: a forgotten password needs an admin's reset (see
  production notes).
* Events come from a JSON file kept in memory (`InMemoryEventRepository`); search is a substring
  match. A database or SIEM would implement the same `EventRepository.find` with the owner filter in
  its query (`WHERE user_id = :owner`) and a proper text index.
* The Docker setup uses Postgres, while the non-Docker development setup uses SQLite; the backend
  suite runs against both (see [How to run](#how-to-run)).
* The baseline migration (`0001`) describes the schema as of the Docker commit. A `penguwave.db`
  from before the `CHECK` constraints were added is stamped at `0001` without them; delete it to
  recreate it.
