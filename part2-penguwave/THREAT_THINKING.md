# PenguWave — Threat Thinking (Task 1)

**What's worth protecting.** The security events describe the company's weak spots: compromised
hosts, leaking accounts, public storage. Whoever reads them knows where to attack next. The user
accounts matter as much, above all the **admin** role, which can create users and see every event.

**Who might attack.** An outsider with no account. A logged-in analyst or viewer who wants more than
their role allows. And the data itself: event titles and descriptions come from monitored systems,
so an attacker can plant text that ends up on an analyst's screen.

**What could go wrong, and what we plan to protect against:**

* **Password guessing** with common or leaked passwords (T1, T2): slow, salted password hashing,
  limits on login attempts, and the same error for every failed login, so nobody learns which
  accounts exist.
* **Session theft or a session that outlives access** (T6, T7, T10): a random token in a cookie
  that page scripts can't read (the starter kept it in `localStorage`). It's checked on the server,
  so logout, disabling or demoting a user takes effect at once. Passwords an admin chose must be
  replaced by the user.
* **Reading other people's data** by calling the API directly, for example another event's ID (T3,
  T4): every request is checked on the server, and non-admins only ever get their own events.
* **Granting yourself more rights**, for example sending `"role": "admin"` (T5): only admins manage
  users, requests with unexpected fields are rejected, and at least one admin always remains.
* **Script injection** through event text or the search box (T8): show text as text, never as
  HTML, and add a strict Content-Security-Policy.
* **Requests forged by another website** (D1) and **injection into database queries** (D2):
  same-site cookies with an origin check, and parameterised queries only.
* **Leaked secrets and internals** (T9): remove the starter's hard-coded passwords and password
  logging, and return safe error messages.
* **Flooding the API during an incident**, when analysts need it most (D5): cap request sizes and
  page sizes.

TLS, MFA/SSO, DDoS protection and secret management belong to the production setup (README). How each
threat is handled in the code, and the tests that prove it:
[DESIGN.md](DESIGN.md#threats-protections-and-tests).
