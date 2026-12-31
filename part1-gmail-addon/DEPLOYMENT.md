# Part 1: test, run and deploy

How to test the add-on, run the model service locally, and deploy both parts to your own Google
account. To just try the deployed add-on, see [How to run](README.md#how-to-run).

## What's deployed right now

| Piece | Where |
|---|---|
| Add-on (test deployment) | Apps Script project `1Qf7lrZstDDzHbq8CZwrQuhW4dFSJtaVbku8lCDRH_IFQNC-B-GUyu61M`, owner chenlipy@gmail.com |
| Model service | Cloud Run `email-scorer-models`, project `email-scorer-22ea74`, us-central1, https://email-scorer-models-1006058827877.us-central1.run.app |
| Model files | Hugging Face, pinned commits, downloaded and checksum-verified at image build (`model-service/fetch-models.mjs`) |

## Prerequisites (to rebuild from scratch)

* Node.js ≥ 22, npm
* A Google account with the Apps Script API turned on: https://script.google.com/home/usersettings
* Google Cloud CLI (`gcloud`) and a GCP project with billing enabled. The usage fits the free tier.

## Project layout

```
addon/                Apps Script project (pushed with clasp)
  appsscript.json     scopes, triggers, urlFetchWhitelist
  DetectionData.js    lists only: brands, free mail, infra, TLDs ┐
  Parse.js            headers, addresses, domains, links          │ pure,
  Features.js         rule / intel / model features              │ unit-tested
  Scoring.js          weights, sigmoid, overrides, explanation   ┘ in Node
  Extract.js          GmailMessage → email object
  Intel.js            one fetchAll batch: Safe Browsing, URLhaus, RDAP, model service
  Settings.js         lists, sensitivity, history (UserProperties)
  Cards.js, Main.js   UI and triggers / actions
  Config.js           non-secret settings (MODEL_SERVICE_URL), showIdentityTokenAudience()
  Secrets.example.js  template for the gitignored Secrets.js (API keys)
model-service/        the ML service (Node + Transformers.js), Dockerfile, tests
  fetch-models.mjs    downloads the models from Hugging Face at pinned commits, checks models.sha256
  url-input.mjs       what the URL model sees: origin + path, tokens collapsed, no query
  benchmark/          the samples and runner the models were chosen with (see MODELS.md)
models/               (gitignored) the fetched models
test/                 node:test unit + golden tests for the add-on logic
docs/screenshots/     screenshots used in the README
```

## 1. Run the tests

```bash
npm test
```
```bash
cd model-service && npm install && node fetch-models.mjs && npm test
```

The add-on tests (53) need no dependencies. The model-service tests (10) run the real models on the
[benchmark](MODELS.md#the-benchmark):
* They fail if the URL model misses a phishing URL or its AUROC drops below 0.97.
* They also cover long non-English text.
* They check Google ID-token verification with a locally generated key.

Golden emails must land in their expected band, with the models and with the model service down:

| Email | With models | Models down |
|---|---|---|
| Newsletter with mailchimp tracking + bit.ly | 8 Safe | 8 Safe |
| Real GitHub password reset (text model says 0.97) | 22 Safe | 4 Safe |
| PayPal look-alike + DMARC fail + mismatched link | 100 Malicious | 100 Malicious |
| CEO-fraud from gmail.com, Reply-To to outlook.com, no links | 70 Malicious | 38 Suspicious |
| `.docm` invoice from an unauthenticated new sender | 94 Malicious | 68 Malicious |
| Colleague's lunch note | 2 Safe | 2 Safe |
| Google "finish setting up" with a `c.gle` link (was 60 Malicious) | 17 Safe | 3 Safe |

## 2. Run the model service locally

```bash
cd model-service && node fetch-models.mjs && SERVICE_KEY=dev-key-change-me MODELS_DIR=../models npm start
```
```bash
curl -s -X POST localhost:7860/score -H "X-Service-Key: dev-key-change-me" -H "Content-Type: application/json" -d '{"urls":["http://paypa1-secure-login.xyz/verify"],"text":"Your account has been suspended. Verify your identity within 24 hours."}'
```

Expected output is about `{"urls":[0.9999],"text":0.98,"ms":…}`. Without the header you get 401.
Locally the shared key is simplest; the deployed service checks each user's Google ID token
(step 3).

## 3. Deploy the model service to Cloud Run

```bash
gcloud config set project YOUR_PROJECT
```
```bash
gcloud services enable run.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com
```

New projects need the build role, otherwise `--source` builds fail with PERMISSION_DENIED:
```bash
PN=$(gcloud projects describe $(gcloud config get project) --format='value(projectNumber)')
```
```bash
gcloud projects add-iam-policy-binding $(gcloud config get project) --member="serviceAccount:${PN}-compute@developer.gserviceaccount.com" --role=roles/run.builder
```

Deploy. The service accepts a user's Google ID token only if it was issued for your Apps Script
project (`ID_TOKEN_AUDIENCES`). You get that value in step 4, so deploy with a placeholder that
accepts nobody, then set it:
```bash
cd model-service && gcloud run deploy email-scorer-models --source . --region us-central1 --allow-unauthenticated --port 7860 --cpu 1 --memory 1Gi --min-instances 0 --max-instances 2 --concurrency 8 --timeout 30 --set-env-vars ID_TOKEN_AUDIENCES=pending
```

Keep only the newest image in Artifact Registry, to stay in the free 0.5 GB:
```bash
gcloud artifacts repositories set-cleanup-policies cloud-run-source-deploy --location us-central1 --policy=model-service/cleanup-policy.json --no-dry-run
```

`--allow-unauthenticated` only means Cloud Run itself doesn't check identity: Cloud Run's own check
would need a token issued for the service URL, and Apps Script can only issue one for its own
project. So the service checks the token itself:
* Google's signature, issuer, audience and expiry are checked, and anything else gets 401.
* `ALLOWED_EMAILS` (`a@x.com,@company.com`) can narrow access to some users. Removing a user from
  it revokes only that user.

## 4. Deploy the add-on (Gmail test deployment)

1. Log in and create the Apps Script project:
   ```bash
   npx clasp login
   ```
   ```bash
   npx clasp create --type standalone --title "Malicious Email Scorer" --rootDir addon
   ```
   clasp overwrites `addon/appsscript.json`, so restore it:
   ```bash
   git checkout addon/appsscript.json
   ```
   Then copy `filePushOrder` from `.clasp.json.example` into `.clasp.json`. DetectionData.js,
   Parse.js, Features.js and Scoring.js must load first.
2. Optionally copy `addon/Secrets.example.js` to `addon/Secrets.js` (gitignored) and add
   `SAFE_BROWSING_API_KEY` / `URLHAUS_AUTH_KEY`, or set them as Script Properties.
3. Set `MODEL_SERVICE_URL` in `addon/Config.js` and add the same URL (with a trailing `/`) to
   `urlFetchWhitelist` in `addon/appsscript.json`.
4. Push the code:
   ```bash
   npx clasp push -f
   ```
5. In the Apps Script editor, go to **Deploy → Test deployments → Google Workspace Add-on → Install**.
6. Authorize once. If the browser has several Google accounts, do it from the editor: select
   `onHomepage`, click **Run**, then **Review permissions**, pick the owner account, then
   **Advanced → Go to Malicious Email Scorer → Allow**. Gmail's own consent popup may pick the
   browser's default account.
7. In the editor, run `showIdentityTokenAudience`. It logs `ID_TOKEN_AUDIENCES=…` (no token). Set
   that value on the service:
   ```bash
   gcloud run services update email-scorer-models --region us-central1 --update-env-vars ID_TOKEN_AUDIENCES=PASTE_THE_VALUE
   ```
8. Open Gmail as that account, click the shield icon in the side panel, and open an email.

**Switching a deployment that still uses the shared key** (`SERVICE_KEY` / `MODEL_SERVICE_KEY`):
1. Push the add-on, and authorize again: it now asks for `openid` and your email address.
2. Run `showIdentityTokenAudience`, then redeploy the service with the line from step 3, using that
   value instead of `pending`. Keep `--set-secrets SERVICE_KEY=service-key:latest` on this one
   deploy, so the add-on keeps working while the token path is checked.
3. Once cards show model results, remove the shared key from the service:
   ```bash
   gcloud run services update email-scorer-models --region us-central1 --remove-secrets SERVICE_KEY
   ```
   Then delete `MODEL_SERVICE_KEY` from `addon/Secrets.js` or the Script Properties.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| Card says "ML models unavailable" | The model service failed or timed out. Check `gcloud logging read 'resource.labels.service_name="email-scorer-models"' --freshness=15m`. Cards don't refresh on their own, so reopen the email. |
| Card says "ML models unavailable" and the service logs 401s | `ID_TOKEN_AUDIENCES` is not your project's value (step 4.7), or the user isn't in `ALLOWED_EMAILS`. |
| "Authorization required" keeps coming back | Consent went to a different Google account. Authorize from the editor (step 4.6). |
| `clasp create` → "Apps Script API not enabled" | Turn it on at script.google.com/home/usersettings for the *same* account, then wait a few minutes. |
| `gcloud run deploy` → PERMISSION_DENIED during the build | Grant `roles/run.builder` (step 3). |

## Cost

All of it runs inside Google Cloud's always-free tier:

| Service | Free allowance | This project |
|---|---|---|
| Cloud Run | 2M requests, 180k vCPU-s, 360k GiB-s / month | about 0.3 s per email, scales to zero, max 2 instances |
| Artifact Registry | 0.5 GB | one image of about 391 MB compressed (CUDA and other-OS binaries stripped), cleanup policy keeps 1 |
| Cloud Build | 2,500 build-min / month | about 3 min per deploy |
| Secret Manager | 6 versions, 10k reads | none once the shared key is retired |
| Cloud Storage | 5 GB (us-central1) | 25 KB of deploy sources |

A ₪7 (about $2) monthly budget with email alerts at 50 / 90 / 100 % watches the billing account.
