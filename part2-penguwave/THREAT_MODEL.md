# PenguWave — Threat Thinking

The threats below were identified while planning, before implementation. Each row maps to a control
in the code; [THREAT_COVERAGE.md](THREAT_COVERAGE.md) links every ID to that code and to the tests
that prove it.

**What we protect.** Security events, which describe our weaknesses: which hosts are compromised,
which accounts leak, where the S3 bucket is public. Also the user accounts, especially the **admin
role**, because an admin can create accounts and read every event.

**Who attacks.** (1) An outsider on the internet with no account. (2) A logged-in analyst or viewer
who wants more than their role allows. (3) Attacker-controlled *data*: event titles and descriptions
come from the systems we monitor, so an attacker can write text that ends up in our UI.

| ID | What could go wrong | What the attacker tries | How we stop it |
|---|---|---|---|
| T1 | Account takeover by guessing | Brute force or credential stuffing on `/login` | argon2id hashes; login attempts limited (per account + client, per account, per client) → 429, with device cookies so strangers can't lock out a browser that logged in before; passwords of 12+ characters |
| T2 | Learning which accounts exist | Compare errors or response times for real vs. fake emails | One message for every failure; unknown emails still run argon2 against a dummy hash |
| T3, T4 | Reading other people's data (IDOR) | Analyst calls `/api/events/evt-002` or `/api/users` directly, or searches for words in others' events | Checked on the server for every request: `AccessPolicy` gives the owner filter, which is part of the event query (search and totals included); users API is admin-only. Another user's event returns **404**, the same as a missing one |
| T5 | Privilege escalation | `PATCH /api/users/…` with `{"role":"admin"}`, or extra JSON fields (`"status"`, `"id"`) | Users API is admin-only; request schemas reject unknown fields; only allowed values; admins can't change themselves; at least one active admin always remains |
| T6 | Stolen session | XSS reads the token from `localStorage` (the starter's design) | Random token in an **HttpOnly**, `Secure`, `SameSite=Strict` cookie. JavaScript can't read it. The DB stores only its SHA-256 |
| T7 | Session that outlives access | Keep using a session after logout, being disabled, a role change, or a password change | Server-side sessions: logout, disable, role change, password reset and delete end them at once, on every device; changing your own password ends your other sessions; 30 min idle and 8 h absolute expiry |
| T10 | A password someone else knows | The admin who created the account, or a leaked password, keeps working forever | Admin-chosen passwords (new account, reset) must be replaced before anything else works; self-service change with the current password; admin reset instead of deleting the account |
| T8 | Stored or reflected XSS | `<img onerror=…>` in an event description or in the search box | Render as text only (removed the starter's `innerHTML` and `dangerouslySetInnerHTML`); a strict CSP on the page |
| T9 | Leaked secrets and internals | Hard-coded passwords, the committed `dist/` bundle, `console.log(password)`, stack traces, values in logs | All removed. One error handler with safe messages; no SQL values or passwords in logs; audit log values escaped |
| D1 | CSRF | Another site makes the browser send a write request | `SameSite=Strict` cookie, plus an Origin / `Sec-Fetch-Site` check on every write; CORS stays closed |
| D2 | Injection | SQL in email or IDs | Only ORM / parameterised queries; inputs validated by type |
| D5 | Alerts unreachable during an incident | Flood the API: huge bodies, huge lists, many logins | Bodies capped, lists paginated, password hashing and sessions per user capped |

**Out of scope for this exercise.** Covered in the README's production section: TLS termination,
MFA/SSO, a WAF/DDoS layer, a shared rate-limit store, secret management, and audit-log shipping.
