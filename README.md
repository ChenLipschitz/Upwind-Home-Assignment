# Upwind Security — Home Assignment

| Part | Status | Where |
|---|---|---|
| **1. Gmail Add-on: Malicious Email Scorer** | Implemented, deployed, tested in Gmail | [`part1-gmail-addon/`](part1-gmail-addon/README.md) · design: [`docs/DESIGN.md`](docs/DESIGN.md) |
| **2. Secure Development: Backend** | Implemented, tested (88 backend, 17 frontend unit, 17 end-to-end tests; mutation-checked; 74 live attack checks) | [`part2-penguwave/`](part2-penguwave/README.md) · threats: [`THREAT_MODEL.md`](part2-penguwave/THREAT_MODEL.md) |

## Part 1 in one minute

A Gmail add-on that scores every opened email from 0 to 100, gives a verdict (Safe / Suspicious /
Malicious), and explains it with the strongest signals.

| Phishing test email: **Malicious 98/100** | Real Google email: **Safe 17/100** |
|---|---|
| ![Phishing email scored Malicious 98/100](part1-gmail-addon/docs/screenshots/malicious-password-phish.png) | ![Google email scored Safe 17/100](part1-gmail-addon/docs/screenshots/safe-google-setup.png) |

More screenshots and how to run it: [How to run the add-on](part1-gmail-addon/README.md#how-to-run-the-add-on).

Three layers feed one weighted feature vector:

* **Rules** (code): SPF/DKIM/DMARC from Gmail's own header, look-alike domains (`paypa1.com`),
  display-name impersonation, link text vs. real destination, risky attachments, pressure language.
* **Threat intel:** Google Safe Browsing, URLhaus, and domain age via RDAP.
* **Two small open-source models** on every email, served by our own Cloud Run service:
  `url-phishing-classifier` on each link and `bert-small-phishing` on the wording. Both were picked
  on our own benchmark of transactional mail and current phishing (see Model selection in the Part 1
  README).

The score is `100 · σ(−3 + Σ wᵢ·fᵢ)`, with overrides for the user's block/trust lists and threat-intel
hits. Models get weight 2.0, so neither can flag an email on its own. They're uncalibrated: the text
model rates a genuine GitHub password reset as 97% phishing.

```
Gmail ─▶ Apps Script add-on ─┬─▶ rules (local)
                             ├─▶ Safe Browsing / URLhaus / RDAP   ┐ one parallel
                             └─▶ model service (Cloud Run, ONNX)  ┘ UrlFetchApp batch
                             ─▶ weighted score ─▶ card: verdict, reasons, block/trust, history
```

**Findings along the way** (details in [`docs/DESIGN.md`](docs/DESIGN.md) §14–§15):
* The commonly suggested `urlbert-tiny-v4-malicious-url-classifier` learned a dataset shortcut:
  `https://www.google.com` scores 99.9% phishing. We switched models and added an acceptance test.
* URL models react to opaque tokens, not phishing: Google's own `c.gle` tracking link scored 99.6%,
  and a real Google email came out Malicious. The fix was in what the model sees (origin and path,
  tokens collapsed) and which links it judges, plus a better URL model chosen on our own benchmark.
* Card add-ons can't run JavaScript in the browser. A click-to-scan popup can run the models in the
  browser but needs a click per email, so the models moved to a service to run on *every* email.
* Two bugs found only in real Gmail testing, both fixed and covered by regression tests:
  * Non-English emails overflowed the text model's 512-token limit.
  * MIME-encoded sender names (`=?UTF-8?B?…?=`) bypassed the display-name check.

## Part 2 in one minute

The PenguWave starter (React analyst portal, no backend) now has a **Python/FastAPI + SQLite**
backend with layered OOP classes: routers → services → repositories, and one `AccessPolicy` class
for authorization.

* **Authentication:** argon2id hashes, an opaque server-side session in an `HttpOnly; Secure;
  SameSite=Strict` cookie (revocable, never visible to JavaScript), idle and absolute expiry,
  rate-limited login, and the same error for every failed login.
* **Authorization:** checked on the server for every request. Admins manage users and see all
  events. Everyone else sees only their own events (another user's event ID returns 404). Every
  `/api/users` route returns 403 to non-admins. Strict schemas block mass assignment, and a role
  change revokes that user's sessions.
* **Starter fixes:** two XSS sinks (`innerHTML`, `dangerouslySetInnerHTML`), hard-coded passwords
  shown in the UI and baked into the committed `dist/`, a password `console.log`, the token in
  `localStorage`, and no role checks.

## Repository layout

```
docs/DESIGN.md            design, research summary, weights rationale, change log
part1-gmail-addon/
  README.md               architecture, features, APIs, **run guide**, security, cost, limitations
  addon/                  Apps Script add-on (clasp)
  model-service/          Node + Transformers.js inference service (Docker / Cloud Run)
  models/                 ONNX models (int8) + export script output
  scripts/                model export / verification
  test/                   unit + golden tests
part2-penguwave/
  README.md               how to run, tech choices, authn/authz, fixes, production deployment
  THREAT_MODEL.md         Task 1: threat thinking
  docker-compose.yml      front (nginx) + back (FastAPI) + db (Postgres): docker compose up --build
  backend/                FastAPI app (app/) + pytest suite (tests/)
  frontend/               React + Vite SPA (starter, wired to the API)
  data/mock_events.json   the 50 provided events
  docs/api_contract.md    the provided API contract
```

## Quick start

```bash
cd part1-gmail-addon && npm test
```
```bash
cd part1-gmail-addon/model-service && npm install && node fetch-models.mjs && npm test
```

**Using the add-on in Gmail** (deployed copy, or installing your own), with screenshots:
[How to run the add-on](part1-gmail-addon/README.md#how-to-run-the-add-on). Full deployment steps
(Cloud Run + Apps Script) are in the [Part 1 run guide](part1-gmail-addon/README.md#run-guide). Part 2 run steps:
[Part 2 README](part2-penguwave/README.md#how-to-run).
