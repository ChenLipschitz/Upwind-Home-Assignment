# PenguWave — Threat Coverage

Every threat from the threat model ([THREAT_MODEL.md](THREAT_MODEL.md)), the protection built for
it, where it lives in the code, and the tests that prove it. Last verified 31 Dec 2026.

**Legend:** ✅ built and tested · 📄 production-only, documented in the
[README's production section](README.md#how-we-would-deploy-this-securely-in-production) · ⚠️ accepted residual risk

## Verification summary

| Suite | What it runs | Result |
|---|---|---|
| Backend (`backend/tests`, pytest) | 88 tests over real HTTP against a fresh database: one test per row of the [test plan](#7-test-plan) (`test_threat_plan.py`), races, limits, audit outcomes and escaping, a forced database failure, password change and reset, server-side search, migrations. Also run on Postgres (3 SQLite-only tests skipped) | **88 / 88** |
| Frontend unit (`src/**/*.test.tsx`, Vitest) | Hostile event text renders as text; logout only on server confirmation; 401 handling with a "session ended" note, including a stale 401 from a previous session; idle timer (warning, sign-out at the server's limit, no requests while idle, throttled keep-alive, re-check on returning to the tab); non-admins redirected from `/users`; a pending password change shows only the change form; search goes to the server | **17 / 17** |
| End-to-end (`frontend/e2e`, Playwright) | Real Chrome, **production build** (with its CSP), throwaway backend: every role, two-device demotion, a real idle sign-out with no background requests, CSRF from a same-site and a cross-site attacker page, lockout, forced password change, admin reset, own change ending other sessions | **17 / 17** |
| Mutation checks | Each protection below removed on purpose, one at a time; a test must fail | **every mutation caught** |
| Live attack script (`backend/scripts/security_probe.py`) | 74 raw-HTTP attacks against a running server | **74 / 74** |
| Dependency and code scans | `pip-audit`, `bandit`, `npm audit --omit=dev` | no findings |
| Independent reviews | Round 1: 4 reviewers mapping the threat model to the code. Round 2: 5 reviewers on correctness, security, frontend, tests and docs | all confirmed findings fixed ([§5](#5-bugs-found-during-review-all-fixed)) |

---

## 1. Access rules

`userId` on an event is treated as **the user it is assigned to**. This is an assumption to confirm:
if it names the person involved in the incident, add an `assigneeId` field and change only
`AccessPolicy.can_view_event` ([access_policy.py](backend/app/security/access_policy.py)).

| Action | Signed out | Analyst or viewer | Admin | Proof |
|---|---|---|---|---|
| List and search events | 401 | assigned events only (search, severity, paging and totals run inside the owner filter, in the repository query) | all events | `test_row_01…`, `test_row_03_two_users_each_see_only_their_assigned_events`, `test_search_runs_on_the_server_over_only_the_events_a_user_may_see`, e2e "analyst › sees only assigned events" |
| Read one event | 401 | assigned only; anything else gives the **same 404 as a missing event** | any | `test_row_04…` (status, body *and* headers) |
| List, create, update, reset the password of, or delete users | 401 | **403** on every route, before any lookup (no ID probing) | allowed, with safeguards | `test_non_admins_get_403_on_every_user_route`, `test_row_02…`, `test_reset_rules`, e2e "Users is hidden and refused" |
| Change own password | 401 | allowed with the current password | allowed with the current password | `test_change_needs_the_current_password_and_a_different_new_one`, e2e "a user changes their own password" |
| Anything but `/me`, logout and own password change, while an admin-chosen password is pending | 401 | **403** | **403** | `test_a_user_created_by_an_admin_must_change_the_password_first` |
| Change event data | 405 | 405 | 405 | `test_events_cannot_be_changed_by_anyone` |

**Permissions are checked on every request:** the user and role are loaded fresh from the database
each time; nothing caches a role ([dependencies.py](backend/app/api/dependencies.py)). The React route
guard and hidden links are only UX; the server answers the same way whatever the page shows.

## 2. Threats

| # | Threat | Protection built | Code | Proof | Status |
|---|---|---|---|---|---|
| T1 | Brute force and credential stuffing | **argon2id** (salted, memory-hard). Each attempt is counted **before** the password check, in one locked step. Limits per 5 min: 5 per account from one client, 20 per account, 20 per client → 429. A browser with a **device cookie** for the account (from an earlier login) has its own limit of 5 instead, so strangers can't lock out the owner | [rate_limiter.py](backend/app/services/rate_limiter.py), [device_cookie.py](backend/app/security/device_cookie.py), [password_hasher.py](backend/app/services/password_hasher.py) | `test_row_11…` (per account+client, per client), `test_one_account_is_limited_across_ips`, `test_parallel_attempts_cannot_get_past_the_login_limit`, `test_parallel_wrong_logins_over_http_get_exactly_the_limit`, `test_strangers_on_many_ips_cannot_lock_out_a_browser_that_logged_in_before`, `test_device_cookie_is_scoped_signed_and_rate_limited`, e2e "repeated wrong passwords are throttled" | ✅ |
| T2 | Account enumeration | Unknown email, wrong password and **disabled** account get the same 401; unknown emails still run argon2 against a dummy hash | [auth_service.py](backend/app/services/auth_service.py) | `test_row_10…` (status, body, headers), `test_wrong_password_unknown_email_and_disabled_user_look_identical`, e2e "same message" | ✅ |
| T3 | Broken access control | `AdminUser` dependency on every `/api/users` route; role read fresh per request | [users_router.py](backend/app/api/users_router.py) | `test_row_02…` (403 **and** no account created) | ✅ |
| T4 | IDOR | List and single-event lookup both go through `AccessPolicy`; the list's owner filter is part of the repository query (`EventFilter.owner_id`), so search and totals can't see others' events; not-yours looks exactly like missing | [event_service.py](backend/app/services/event_service.py), [event_repository.py](backend/app/repositories/event_repository.py) | `test_row_03…`, `test_row_04…`, `test_search_runs_on_the_server_over_only_the_events_a_user_may_see`, probe (38 IDs, plus a search term shared with other users' events) | ✅ |
| T5 | Privilege escalation, mass assignment | One schema per action (`extra="forbid"`, enum values), and `CHECK` constraints in the table so not even raw SQL can store an unknown role or status. No self-change or self-delete. "Actor is still an admin" and "an active admin remains" are checked **in the same SQL statement as the write** | [schemas.py](backend/app/domain/schemas.py), [user_service.py](backend/app/services/user_service.py), [user_repository.py](backend/app/repositories/user_repository.py) | `test_row_09…` (400 **and** record unchanged), `test_each_admin_guard_blocks_on_its_own`, `test_two_admins_demoting_each_other_at_once_leave_one_admin`, `test_database_itself_refuses_unknown_roles_and_statuses` | ✅ |
| T6 | Session hijacking and fixation | Fresh 256-bit token per login, only its SHA-256 stored. Cookie `HttpOnly; Secure; SameSite=Strict; Path=/api`. Re-login ends the previous session; at most 10 sessions per user | [auth_service.py](backend/app/services/auth_service.py), [auth_router.py](backend/app/api/auth_router.py) | `test_cookie_is_secure_by_default`, `test_logging_in_again_ends_the_previous_session`, `test_sessions_per_user_are_capped`, e2e "logout kills it" (cookie invisible to JavaScript, stolen cookie dead) | ✅ |
| T7 | Stale sessions | 30 min idle, 8 h absolute. Logout deletes the session (the UI only says "signed out" once the server confirms). An idle timer (no polling) clears the screen at the server's idle limit; returning to the tab re-checks the session. Role or status change ends **every** session of that user; deletion removes them with the row | [user_service.py](backend/app/services/user_service.py), [AuthProvider.tsx](frontend/src/auth/AuthProvider.tsx) | `test_row_05…` and e2e "demoted… on two devices", `test_row_06…` (row removed), `test_deleting_a_user_ends_their_live_session`, `test_login_and_me_tell_the_app_the_idle_limit`, e2e "idle sign-out" (real 1-minute limit, only the logout request sent) and "disable… out as soon as they look", Vitest logout and session-check tests | ✅ |
| T8 | Stored or reflected XSS | React text rendering only; **CSP on the built page** (`script-src 'self'`, `object-src 'none'`, `base-uri 'none'`…); API sends `CSP: default-src 'none'` and `nosniff` | [EventsPage.tsx](frontend/src/pages/EventsPage.tsx), [vite.config.ts](frontend/vite.config.ts) | `EventsPage.test.tsx` (fails on the starter's code), `test_row_07…`, e2e "markup… runs nothing" and "strict CSP blocks injected scripts" | ✅ |
| T9 | Information disclosure, log forging | Response schemas with no password field; generic 500s that keep the security headers; SQL parameters hidden from logs; audit values with unusual characters JSON-quoted; route template, not raw URL, in denial lines | [error_handlers.py](backend/app/api/error_handlers.py), [database.py](backend/app/database.py), [audit_log.py](backend/app/services/audit_log.py) | `test_row_12…` (forced DB failure), `test_user_controlled_text_cannot_forge_audit_lines`, `test_validation_errors_do_not_echo_submitted_values` | ✅ |

**HttpOnly is only one layer.** It stops JavaScript from reading the cookie, but a script running in
the page could still send requests as the user. That is why T8 has two layers of its own.

## 3. Risks from the backend design

| # | Design choice → risk | Protection built | Proof | Status |
|---|---|---|---|---|
| D1 | Cookie auth → CSRF | `SameSite=Strict` + Origin / `Sec-Fetch-Site` allowlist on every write (rejects `null`, look-alikes) + CORS closed; form-style bodies fail the JSON schemas. No CSRF token: reasoning in the README | `test_row_08…` (4 origin variants, role unchanged), `test_plain_text_posts_like_html_forms_send_are_refused`, e2e CSRF from a **same-site page on another port** (only the server check can stop it; fails if the check is removed) and from a cross-site page | ✅ |
| D2 | SQL database → injection | ORM and parameterised queries only; query inputs are an enum and bounded integers; unknown query parameters → 400 | `test_lists_are_paginated_with_a_total`, probe | ✅ |
| D3 | JSON bodies → overwriting protected values | One schema per action, unknown fields rejected | `test_row_09…` | ✅ |
| D4 | Error handling → leaks | Safe messages only; server keeps the diagnostic without the values | `test_row_12…` | ✅ |
| D5 | Expensive requests → unavailable during an incident | Bodies over **16 KB → 413**; lists paginated (`limit` ≤ 500, `offset` ≤ 1,000,000); at most 4 argon2 runs at once and never while holding the DB write lock; ≤ 10 sessions per user; SQLite WAL + 15 s busy timeout | `test_oversized_bodies_are_refused_before_being_read`, `test_huge_offset_is_rejected_not_a_server_error`, `test_sessions_per_user_are_capped` | ✅ |
| D6 | Bearer token (contract) replaced by cookie | Documented with the frontend changes it required | — | ✅ |

## 4. Production items

| Item | Status |
|---|---|
| MFA / 2FA, admins first; SSO with central offboarding | 📄 |
| Audit logging: who, which account, when, **whether it succeeded** | ✅ built (`test_audit_log_records_outcome_of_every_user_change`, `test_login_outcomes_are_audited_without_secrets`) · 📄 restricted access, central forwarding |
| Monitoring: failed-login spikes, `denied` bursts, unexpected admin changes | 📄 (the log lines exist) |
| HTTPS / TLS; Secure cookies verified after deploy | ✅ `Secure` by default · 📄 TLS at the proxy |
| Secrets: none in Git, bundle or logs; demo seeder off by default; rotate exposed secrets | ✅ `PENGUWAVE_SEED_DEMO_USERS` defaults to false (in compose too), seed passwords need 12+ chars (`test_demo_users_are_off_by_default_and_follow_the_password_policy`); a generated, printed password must be changed at first login (`test_seeded_users_with_generated_passwords_must_change_them`) · 📄 secret manager, rotation |
| Leaked or admin-known passwords | ✅ self-service change (ends other sessions), admin reset (ends all sessions), forced change of admin-chosen passwords (`test_passwords.py`, e2e) |
| Schema changes | ✅ Alembic migrations applied on startup; pre-migration databases adopted (`test_migrations.py`, on SQLite and Postgres) |
| Supply chain | ✅ `pip install --require-hashes` from `requirements.lock`, `npm ci` with lockfile integrity, base images pinned by digest · 📄 Dependabot/Renovate for updates |
| Availability: shared limiter counters, WAF / DDoS | ✅ app-level bounds (D5) · 📄 Redis, WAF |
| Client IP can't be faked to dodge limits | ✅ `python -m app` ignores `X-Forwarded-For` unless a proxy is configured (`test_server_options.py`) |

## 5. Bugs found during review (all fixed)

| Found by | Bug | Fix | Regression test |
|---|---|---|---|
| live probe | `X-Forwarded-For` trusted from the Vite proxy: clients chose their own IP | launcher ignores it unless configured | `test_server_options.py` |
| round 1 | 30 parallel wrong guesses beat a limit of 5 | atomic check-and-count before argon2 | `test_parallel_attempts…` (slow clock: fails without the lock) |
| round 1 | 5 bad attempts from anywhere locked the account | per account+client tight limit, looser per account | `test_strangers_cannot_lock…`, `test_one_account_is_limited_across_ips` |
| round 1 | two admins demoting each other could leave **zero admins** | guards inside the write statement | `test_two_admins…`, `test_each_admin_guard…` |
| round 1 | dead sessions not deleted (rolled back); re-login kept the old session | commit the check separately; revoke on re-login | `test_row_06…`, `test_logging_in_again…` |
| round 1 | SQL parameters (hashes) in error logs; audit "success" before commit; 500s without headers | `hide_parameters`; post-commit audit; headers on 500 | `test_row_12…`, audit tests |
| round 1 | no CSP on the page, no body limit, no pagination | added | e2e CSP, `test_oversized…`, `test_lists…` |
| Docker / Postgres | on Postgres, two admins demoting each other could still leave **zero admins** (different rows, concurrent transactions); 10/10 runs failed | lock active admin rows `FOR UPDATE` before the guarded write | `test_two_admins…` on Postgres (`PENGUWAVE_TEST_DATABASE_URL`), 10/10 green |
| round 2 | crafted IDs and paths could forge audit lines and fields | escape values; log route templates | `test_user_controlled_text_cannot_forge_audit_lines` |
| round 2 | role change racing a deletion → 500; two deletes racing → misleading 400 | refresh only on success; 404 when the target vanished | `test_racing_change_and_delete_of_one_user_never_return_500` |
| round 2 | creating a user held the DB write lock while hashing (other writes could time out) | hash before any DB access; WAL; busy timeout | code ordering in `UserService.create` |
| round 2 | `last_seen_at` lost when a request failed | session check committed on its own | `get_current_user` |
| round 2 | valid logins could create unlimited sessions; huge `offset` → 500; slash redirect echoed `Host`; DB file world-readable; demo admin created on any empty DB | session cap; bound; no redirects; `0600`; seeder off by default | `test_sessions_per_user…`, `test_huge_offset…`, `test_trailing_slash…`, `test_database_file…`, `test_demo_users…` |
| round 2 | failed logout showed "signed out" though the session lived; a late 401 could sign out the next user | logout only on confirmation; per-session request generations | Vitest `AuthProvider.test.tsx` |
| round 2 | **the e2e CSRF test could not fail** (its requests were never sent); `npm test` ran Playwright files and failed; several tests asserted too little | real POST attack from a same-site page; Vitest scoped to `src/`; exact assertions; mutation-checked | e2e CSRF tests (fail with the Origin check removed) |

## 6. Accepted residual risks

| Risk | Why accepted | Next step |
|---|---|---|
| ⚠️ Rate limiter in memory (per process, resets on restart) | Correct for one instance | Redis |
| ⚠️ An attacker with 4+ IPs can lock a known account for 5 minutes **for browsers that never logged in to it** (device cookies exempt the owner's browsers) | The usual lockout trade-off, narrowed | MFA, then looser limits |
| ⚠️ Starter's demo passwords remain in git history | They work nowhere here | Rewrite history before publishing a real deployment |
| ⚠️ `userId` meaning not confirmed | Documented assumption | Confirm with the product owner |
| ⚠️ No MFA or SSO; no reset by email (an admin resets, and the user must then choose their own) | Out of scope | Production items |

## 7. Test plan

Each row is a scenario and its expected result. `backend/tests/test_threat_plan.py` has one test per
row (`test_row_01` … `test_row_12`), quoting it; the e2e column replays it in a real browser.

| # | Scenario | Expected result | Backend test | E2E |
|---|---|---|---|---|
| 1 | A signed-out visitor requests events | 401 | `test_row_01…` | "signed out › … API stay closed" |
| 2 | An analyst sends a direct request to create a user | 403, no account created | `test_row_02…` | "analyst › … refused" |
| 3 | Two users have different assigned events | each list contains only their events | `test_row_03…` | "analyst › sees only assigned events" |
| 4 | An analyst requests another person's event | same 404 as a missing event | `test_row_04…` | "analyst › … refused" |
| 5 | An admin is demoted while signed in on two devices | both sessions lose access immediately | `test_row_05…` | "demoted… on two devices" |
| 6 | A user logs out or the session expires | the old token no longer works | `test_row_06…` | "logout kills it on the server" |
| 7 | An event description or search term contains HTML | literal text, no code runs | `test_row_07…` (+ Vitest) | "markup… runs nothing" |
| 8 | A cross-site request tries to change a role | rejected, role unchanged | `test_row_08…` | both CSRF tests |
| 9 | A request includes an unexpected field | rejected, record unchanged | `test_row_09…` | — |
| 10 | Unknown email or wrong password | same generic failure | `test_row_10…` | "same message" |
| 11 | A client exceeds the login limit | 429 | `test_row_11…` | "repeated wrong passwords are throttled" |
| 12 | Admin lists users, or the database fails | no hashes, tokens, stack traces or SQL | `test_row_12…` | "API responses… no secrets" |
