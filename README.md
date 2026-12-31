# Upwind Security — Home Assignment

**New here? Read [`START_HERE.md`](START_HERE.md)** for how to run and start everything.

| Part | Status | Where |
|---|---|---|
| **1. Gmail Add-on: Malicious Email Scorer** | Implemented, deployed, tested in Gmail. Detection combines rules, threat intel and **two open-source ML models** | [`part1-gmail-addon/`](part1-gmail-addon/README.md) · models & benchmark: [`MODELS.md`](part1-gmail-addon/MODELS.md) · design: [`docs/DESIGN.md`](docs/DESIGN.md) |
| **2. Secure Development: Backend** | Implemented, tested (88 backend, 17 frontend unit, 17 end-to-end tests; mutation-checked; 74 live attack checks) | [`part2-penguwave/`](part2-penguwave/README.md) · **Task 1 threat thinking: [`THREAT_THINKING.md`](part2-penguwave/THREAT_THINKING.md)** |

## Part 1 in one minute

A Gmail add-on that scores every opened email from 0 to 100, gives a verdict (Safe / Suspicious /
Malicious), and explains it with the strongest signals. **Detection uses open-source machine-learning
models** from Hugging Face, alongside rules and threat intelligence. No proprietary or paid ML
model is involved:

| Open-source model | License | What it scores |
|---|---|---|
| [`Project-Bastion/url-phishing-classifier`](https://huggingface.co/Project-Bastion/url-phishing-classifier) (DistilRoBERTa, int8 ONNX) | Apache-2.0 | every link in the email |
| [`onnx-community/bert-small-phishing-ONNX`](https://huggingface.co/onnx-community/bert-small-phishing-ONNX) (BERT-small, int8 ONNX, from [`David-Egea/bert-small-phishing`](https://huggingface.co/David-Egea/bert-small-phishing)) | MIT | the subject and body text |

* **Where they run:** on every email, with the open-source Transformers.js and ONNX Runtime, in our
  own Cloud Run service.
* **How they're used:** the weights are pinned to a Hugging Face commit and SHA-256 checked.
* **How they were chosen:** on our own benchmark. See [`MODELS.md`](part1-gmail-addon/MODELS.md).

| Phishing test email: **Malicious 98/100** | Real Google email: **Safe 17/100** |
|---|---|
| ![Phishing email scored Malicious 98/100](part1-gmail-addon/docs/screenshots/malicious-password-phish.png) | ![Google email scored Safe 17/100](part1-gmail-addon/docs/screenshots/safe-google-setup.png) |

More screenshots and how to run it: [Part 1 README](part1-gmail-addon/README.md#how-to-run).

Three layers feed one weighted feature vector:

* **Rules** (code): SPF/DKIM/DMARC from Gmail's own header, look-alike domains (`paypa1.com`),
  display-name impersonation, link text vs. real destination, risky attachments, pressure language.
* **Threat intel:** Google Safe Browsing, URLhaus, and domain age via RDAP.
* **Two open-source ML models** (above) on every email: one on each link, one on the wording.
  They were picked on our own benchmark of transactional mail and current phishing. The models, how
  we chose them and the full benchmark results:
  [`part1-gmail-addon/MODELS.md`](part1-gmail-addon/MODELS.md).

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

The PenguWave starter (React analyst portal, no backend) now has a **Python/FastAPI** backend
(SQLite for local development, Postgres in Docker) with layered OOP classes: routers → services → repositories, and one `AccessPolicy` class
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
START_HERE.md             how to run and start everything, both parts
docs/DESIGN.md            design, research summary, weights rationale, change log
part1-gmail-addon/
  README.md               architecture, APIs, features, limitations, screenshots
  MODELS.md               the models, how we chose them, the benchmark and its results
  DEPLOYMENT.md           tests, local model service, deployment, troubleshooting, cost
  addon/                  Apps Script add-on (clasp)
  model-service/          Node + Transformers.js inference service (Docker / Cloud Run), benchmark/
  test/                   unit + golden tests
part2-penguwave/
  README.md               how to run, authentication, authorization, production deployment
  THREAT_THINKING.md      Task 1: threat thinking (half a page)
  DESIGN.md               tech choices, backend structure, full auth design, starter fixes, API changes,
                          threats → protections → tests
  docker-compose.yml      front (nginx) + back (FastAPI) + db (Postgres): docker compose up --build
  backend/                FastAPI app (app/) + pytest suite (tests/)
  frontend/               React + Vite SPA (starter, wired to the API)
  data/mock_events.json   the 50 provided events
  docs/api_contract.md    the provided API contract
```

## Quick start

Step-by-step for both parts (try the deployed add-on, tests, local runs, Docker, deployment):
[`START_HERE.md`](START_HERE.md).
