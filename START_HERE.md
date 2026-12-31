# Start here

How to run and start everything in this repository, step by step. Details live in each part's own
docs; this page is the shortest path to seeing both parts work.

| Part | What it is | Fastest way to see it |
|---|---|---|
| **1. Gmail add-on** ([`part1-gmail-addon/`](part1-gmail-addon/README.md)) | Scores every opened email 0–100 with rules, threat intel and two ML models | Open Gmail with the deployed add-on, or run its tests |
| **2. PenguWave** ([`part2-penguwave/`](part2-penguwave/README.md)) | FastAPI + React security-events portal with users, roles and authorization | `docker compose up` |

## Prerequisites

| Tool | Needed for |
|---|---|
| Node.js ≥ 22 and npm | Part 1 tests and model service; Part 2 frontend |
| Python 3.12+ | Part 2 backend without Docker |
| Docker with Compose | Part 2 in three containers; Part 2 tests on Postgres (optional) |
| Google account, Google Cloud CLI (`gcloud`), a GCP project with billing | Only to deploy your own copy of Part 1 |

---

## Part 1: Gmail add-on

### Try the deployed add-on (no setup)

The add-on is installed as a Gmail test deployment on chenlipy@gmail.com, and its model service runs
on Cloud Run.

1. Open Gmail as chenlipy@gmail.com: `https://mail.google.com/mail/?authuser=chenlipy@gmail.com`.
2. Click the shield icon **Malicious Email Scorer** in the side panel.
3. Open any email. The card shows the score, verdict and reasons within a few seconds.

Another Google account can use it once the Apps Script project is shared with it as an **Editor**:
open the project, then **Deploy → Test deployments → Install**.

### Run the tests

```bash
cd part1-gmail-addon && npm test
```

The model-service tests download the two models (about 120 MB, pinned and checksum-verified) the
first time:

```bash
cd part1-gmail-addon/model-service && npm install && node fetch-models.mjs && npm test
```

### Run the model service locally

```bash
cd part1-gmail-addon/model-service && node fetch-models.mjs && SERVICE_KEY=dev-key-change-me MODELS_DIR=../models npm start
```

In a second terminal:

```bash
curl -s -X POST localhost:7860/score -H "X-Service-Key: dev-key-change-me" -H "Content-Type: application/json" -d '{"urls":["http://paypa1-secure-login.xyz/verify"],"text":"Your account has been suspended. Verify your identity within 24 hours."}'
```

### Deploy your own copy

Two pieces, in this order: the model service on Cloud Run, then the add-on with clasp. Every
command is in [`part1-gmail-addon/DEPLOYMENT.md`](part1-gmail-addon/DEPLOYMENT.md).

### Compare models on the benchmark

```bash
cd part1-gmail-addon/model-service && node benchmark/bench.mjs ../models
```

How the models were chosen and the results: [`part1-gmail-addon/MODELS.md`](part1-gmail-addon/MODELS.md).

---

## Part 2: PenguWave

### With Docker (three containers)

```bash
cd part2-penguwave && cp .env.example .env
```

Set `POSTGRES_PASSWORD` in `part2-penguwave/.env` (for example from `openssl rand -base64 24`).
For demo users, also set `PENGUWAVE_SEED_DEMO_USERS=true` and the three
`PENGUWAVE_SEED_*_PASSWORD` values (12+ characters). Then:

```bash
cd part2-penguwave && docker compose up --build
```

Open http://localhost:8080 and sign in as `admin@penguwave.io` with the password you set.

### Without Docker (development)

Backend, on SQLite (its `.env` turns demo users on; their passwords are printed once in the console):

```bash
cd part2-penguwave/backend && python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt && cp .env.example .env && .venv/bin/python -m app
```

Frontend, in a second terminal:

```bash
cd part2-penguwave/frontend && npm install && npm run dev
```

Open http://localhost:5173.

### Run the tests

```bash
cd part2-penguwave/backend && .venv/bin/pytest
```
```bash
cd part2-penguwave/frontend && npm test && npm run lint && npm run build
```

End-to-end in a real Chrome, against the production build and a throwaway backend:

```bash
cd part2-penguwave/frontend && npm run test:e2e
```

The backend suite on Postgres, the security probe and the test plan:
[`part2-penguwave/DESIGN.md`](part2-penguwave/DESIGN.md#docker-setup-details-and-the-full-test-runs) and
[`part2-penguwave/THREAT_COVERAGE.md`](part2-penguwave/THREAT_COVERAGE.md).

---

## Where to read next

| Topic | File |
|---|---|
| Part 1 overview: architecture, APIs, features, limitations | [`part1-gmail-addon/README.md`](part1-gmail-addon/README.md) |
| Part 1 models and benchmark | [`part1-gmail-addon/MODELS.md`](part1-gmail-addon/MODELS.md) |
| Part 1 deployment, troubleshooting, cost | [`part1-gmail-addon/DEPLOYMENT.md`](part1-gmail-addon/DEPLOYMENT.md) |
| Part 1 design and research | [`docs/DESIGN.md`](docs/DESIGN.md) |
| Part 2 overview: how to run, authentication, authorization, production | [`part2-penguwave/README.md`](part2-penguwave/README.md) |
| Part 2 design in depth: tech choices, structure, full auth flow, starter fixes, API changes | [`part2-penguwave/DESIGN.md`](part2-penguwave/DESIGN.md) |
| Part 2 threat model and test coverage | [`part2-penguwave/THREAT_MODEL.md`](part2-penguwave/THREAT_MODEL.md), [`part2-penguwave/THREAT_COVERAGE.md`](part2-penguwave/THREAT_COVERAGE.md) |
