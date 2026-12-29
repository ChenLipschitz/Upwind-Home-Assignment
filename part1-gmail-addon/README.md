# Part 1 — Gmail Add-on: Malicious Email Scorer

A Gmail add-on that scores the opened email from 0 to 100, gives a verdict (Safe / Suspicious /
Malicious), and explains it with the signals that contributed most. It combines three layers:
**rules** written in code, **threat intelligence** lookups, and **two small open-source ML models**
(ONNX, run on every email by a small model service).

Design rationale, research and trade-offs: [`../docs/DESIGN.md`](../docs/DESIGN.md).

## Architecture

```
Gmail side panel ◀─ card ─ Apps Script add-on (runs on Google's servers, on every opened email)
                            Extract → rule features ─┐
                            UrlFetchApp.fetchAll ────┼─▶ Safe Browsing, URLhaus, RDAP (threat intel)
                              (one parallel batch)   └─▶ model service (Cloud Run, X-Service-Key)
                                                          Node + Transformers.js + onnxruntime
                                                          urlbert-tiny (each link) + bert-small (wording)
                            Features → Scoring → card
```

* Everything runs automatically when an email is opened. The models add about 0.2 s, in parallel
  with the threat-intel lookups.
* **Why a model service and not the browser:** a card-based add-on has no client-side JavaScript. Google
  renders the cards, so the add-on can't run a model in the user's browser. The only in-browser
  options are a popup the user clicks (built first, see DESIGN.md §14) or a separate Chrome
  extension. Running on every email without a click means the models must run server-side.
* If the model service is unreachable, the model features show as "not evaluated" and the score is
  computed from rules and intel alone. The card subtitle says so.

### Scoring

`score = round(100 · σ(−3 + Σ wᵢ·fᵢ))`. Each feature fᵢ ∈ [0, 1] has a weight in
[`addon/Scoring.js`](addon/Scoring.js):

| Tier | Weight | Features | Meaning |
|---|---|---|---|
| Near-conclusive | 2.5–3.0 | look-alike sender domain, dangerous attachment, threat-intel hit | enough on its own to reach Suspicious |
| Strong / uncalibrated | 2.0 | DMARC fail, **URL model**, **text model** | needs another signal to agree before it flags anything |
| Contextual | 0.5–1.5 | SPF/DKIM, Reply-To / Return-Path mismatch, display-name impersonation, link-text mismatch, URL structure, new domain, pressure language, forms, first-time sender | common in legitimate mail, so only meaningful in combination |
| Reassuring | −1.0 | DMARC pass for an organizational (non-freemail) domain | the sender is who it claims to be |

Overrides: your blocklist → 100. Safe Browsing or URLhaus hit → at least 90. Your trusted list →
at most 20. A signal that couldn't be checked counts as 0 and is listed as **"not evaluated"**,
never as "passed".

## Implemented features

* **Headers:** SPF / DKIM / DMARC from Gmail's own `Authentication-Results` header. We only read the
  `mx.google.com` header, because senders can add fake ones. Reply-To and Return-Path mismatch.
* **Sender identity:** brand look-alikes (homoglyphs like `paypa1`, `rnicrosoft`, edit distance, brand
  + extra words, brand in a subdomain, punycode), display-name impersonation, first-time sender.
* **Links:** visible text vs. real destination, raw IPs, `@` tricks, shorteners, high-abuse TLDs,
  free-hosting subdomains, deep subdomains, plain http.
* **Content and attachments:** pressure / credential / payment language, embedded forms and password
  fields, executables, double extensions (`invoice.pdf.exe`), disk images, HTML/SVG attachments,
  macro-enabled Office files.
* **Threat intel:** Google Safe Browsing v4, URLhaus, and domain age via RDAP (registry servers
  called directly), all fetched in parallel and cached for 6 h.
* **ML on every email:** `urlbert-tiny-v4-phishing-classifier` (4.7 MB int8) on each link and
  `bert-small-phishing` (29 MB int8) on the subject and body, served by `model-service/` on Cloud Run
  (about 60–200 ms per email).
* **User controls:** block or trust a sender or domain, sensitivity (low / normal / high), history of
  the last 20 scans with no content stored, and "N earlier non-safe emails from this domain".
* **Explanation:** top reasons with concrete evidence, reassuring signals, and an "All signals" card
  with value × weight for every feature.

## APIs used

| API | Why |
|---|---|
| Apps Script `CardService`, `GmailApp` (current-message scope) | UI and reading the opened message |
| `PropertiesService` (user), `CacheService` (user/script) | settings, history, intel and model-result caches |
| `UrlFetchApp.fetchAll` | intel lookups and the model service, in one parallel batch |
| Google Safe Browsing v4 `threatMatches:find` | known phishing/malware URLs (needs an API key) |
| URLhaus `/v1/url/` (abuse.ch) | known malware-distribution URLs (needs a free Auth-Key) |
| RDAP (registry servers from the IANA bootstrap) | domain registration date |
| Model service `POST /score` (our Cloud Run service) | URL and text classifier probabilities |
| Transformers.js 4.3.2 + onnxruntime-node | running the ONNX models inside the service |

## Project layout

```
addon/                Apps Script project (pushed with clasp)
  appsscript.json     scopes, triggers, urlFetchWhitelist
  Parse.js            headers, addresses, domains, links          ┐ pure,
  Features.js         rule / intel / model features              │ unit-tested
  Scoring.js          weights, sigmoid, overrides, explanation   ┘ in Node
  Extract.js          GmailMessage → email object
  Intel.js            one fetchAll batch: Safe Browsing, URLhaus, RDAP, model service
  Settings.js         lists, sensitivity, history (UserProperties)
  Cards.js, Main.js   UI and triggers / actions
  Config.js           non-secret settings (MODEL_SERVICE_URL)
  Secrets.example.js  template for the gitignored Secrets.js (MODEL_SERVICE_KEY, API keys)
model-service/        the ML service (Node + Transformers.js), Dockerfile, tests
models/               prepared ONNX models (also on GitHub Pages; the image verifies SHA-256)
scripts/prepare_models.py   export + quantize + verify the models
test/                 node:test unit + golden tests for the add-on logic
```

## Run guide

### What's deployed right now
| Piece | Where |
|---|---|
| Add-on (test deployment) | Apps Script project `1Qf7lrZstDDzHbq8CZwrQuhW4dFSJtaVbku8lCDRH_IFQNC-B-GUyu61M`, owner chenlipy@gmail.com |
| Model service | Cloud Run `email-scorer-models`, project `email-scorer-22ea74`, us-central1, https://email-scorer-models-1006058827877.us-central1.run.app |
| Model files | GitHub Pages of this repo (`part1-gmail-addon/models/`), downloaded and checksum-verified at image build |

To try it, open Gmail as the project owner and click the shield icon in the right-hand side panel,
then open any email. The card appears within about 2–3 s.

### Prerequisites (to rebuild from scratch)
* Node.js ≥ 22, npm
* A Google account with the Apps Script API turned on: https://script.google.com/home/usersettings
* Google Cloud CLI (`gcloud`) and a GCP project with billing enabled. The usage fits the free tier.
* Python 3 with `torch transformers onnx onnxruntime onnxscript`. Only needed to re-export the models.

### 1. Run the tests
```bash
npm test
```
```bash
cd model-service && npm install && npm test
```
The add-on tests (36) need no dependencies. The model-service tests (5) run the real models from
`models/`, including a regression test for long non-English text.

Golden emails must land in their expected band, with the models and with the model service down:

| Email | With models | Models down |
|---|---|---|
| Newsletter with mailchimp tracking + bit.ly | 24 Safe | 8 Safe |
| Real GitHub password reset (text model says 0.92) | 20 Safe | 4 Safe |
| PayPal look-alike + DMARC fail + mismatched link | 100 Malicious | 100 Malicious |
| CEO-fraud from gmail.com, Reply-To to outlook.com, no links | 81 Malicious | 38 Suspicious |
| `.docm` invoice from an unauthenticated new sender | 92 Malicious | 68 Malicious |
| Colleague's lunch note | 2 Safe | 2 Safe |

### 2. (Optional) Re-create the models
Already done; the output is committed in `models/`.
```bash
python -I scripts/prepare_models.py
```
This exports urlbert to ONNX, quantizes it to int8, compares it to PyTorch, and fails if the
acceptance set regresses. If the files change, regenerate `model-service/models.sha256`, from
`models/`:
```bash
sha256sum $(find . -type f -not -name '*.sha256' | sed 's#^\./##' | sort) > ../model-service/models.sha256
```

### 3. Run the model service locally
```bash
cd model-service && SERVICE_KEY=dev-key-change-me MODELS_DIR=../models npm start
```
```bash
curl -s -X POST localhost:7860/score -H "X-Service-Key: dev-key-change-me" -H "Content-Type: application/json" -d '{"urls":["http://paypa1-secure-login.xyz/verify"],"text":"Your account has been suspended. Verify your identity within 24 hours."}'
```
Expected output is about `{"urls":[0.9999],"text":0.98,"ms":…}`. Without the header you get 401.

### 4. Deploy the model service to Cloud Run
```bash
gcloud config set project YOUR_PROJECT
```
```bash
gcloud services enable run.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com secretmanager.googleapis.com
```
Create the shared key without ever printing it, and keep a copy for the add-on (step 5):
```bash
python3 -c "import secrets; print(secrets.token_urlsafe(32), end='')" | tee /dev/stderr | gcloud secrets create service-key --data-file=-
```
Allow the runtime account to read the secret. New projects also need the build role, otherwise
`--source` builds fail with PERMISSION_DENIED:
```bash
PN=$(gcloud projects describe $(gcloud config get project) --format='value(projectNumber)')
```
```bash
gcloud secrets add-iam-policy-binding service-key --member="serviceAccount:${PN}-compute@developer.gserviceaccount.com" --role=roles/secretmanager.secretAccessor
```
```bash
gcloud projects add-iam-policy-binding $(gcloud config get project) --member="serviceAccount:${PN}-compute@developer.gserviceaccount.com" --role=roles/run.builder
```
Deploy:
```bash
cd model-service && gcloud run deploy email-scorer-models --source . --region us-central1 --allow-unauthenticated --port 7860 --cpu 1 --memory 1Gi --min-instances 0 --max-instances 2 --concurrency 8 --timeout 30 --set-secrets SERVICE_KEY=service-key:latest
```
Keep only the newest image in Artifact Registry, to stay in the free 0.5 GB:
```bash
gcloud artifacts repositories set-cleanup-policies cloud-run-source-deploy --location us-central1 --policy=model-service/cleanup-policy.json --no-dry-run
```
`--allow-unauthenticated` only means Cloud Run doesn't check Google identity. The service itself
rejects any request without the `X-Service-Key` header (401).

### 5. Deploy the add-on (Gmail test deployment)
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
   Then copy `filePushOrder` from `.clasp.json.example` into `.clasp.json`. Parse.js, Features.js and
   Scoring.js must load first.
2. Copy `addon/Secrets.example.js` to `addon/Secrets.js` (gitignored) and set `MODEL_SERVICE_KEY` to
   the key from step 4. Optionally add `SAFE_BROWSING_API_KEY` / `URLHAUS_AUTH_KEY`. Any of these can
   instead be set as Script Properties.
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
7. Open Gmail as that account, click the shield icon in the side panel, and open an email.

### Troubleshooting
| Symptom | Cause / fix |
|---|---|
| Card says "ML models unavailable" | The model service failed or timed out. Check `gcloud logging read 'resource.labels.service_name="email-scorer-models"' --freshness=15m`. Cards don't refresh on their own, so reopen the email. |
| "Authorization required" keeps coming back | Consent went to a different Google account. Authorize from the editor (step 5.6). |
| `clasp create` → "Apps Script API not enabled" | Turn it on at script.google.com/home/usersettings for the *same* account, then wait a few minutes. |
| `gcloud run deploy` → PERMISSION_DENIED during the build | Grant `roles/run.builder` (step 4). |

## Cost

All of it runs inside Google Cloud's always-free tier:

| Service | Free allowance | This project |
|---|---|---|
| Cloud Run | 2M requests, 180k vCPU-s, 360k GiB-s / month | about 0.3 s per email, scales to zero, max 2 instances |
| Artifact Registry | 0.5 GB | one image of about 324 MB (CUDA and other-OS binaries stripped), cleanup policy keeps 1 |
| Cloud Build | 2,500 build-min / month | about 3 min per deploy |
| Secret Manager | 6 versions, 10k reads | 1 version |
| Cloud Storage | 5 GB (us-central1) | 25 KB of deploy sources |

A ₪7 (about $2) monthly budget with email alerts at 50 / 90 / 100 % watches the billing account.

## Security decisions

* **Least privilege:** the add-on can read only the message that's open
  (`gmail.addons.current.message.readonly`). It can't search the mailbox. That's why "first-time
  sender" relies on our own scan history rather than a mailbox search, which would need the much
  broader `gmail.readonly` scope.
* **We never visit links from the email.** URLs go only to reputation APIs. Outbound hosts are
  restricted by `urlFetchWhitelist`.
* **Email content sent out is minimal.** The model service gets the links and the first 2,000
  characters of subject and body. That's the price of running models automatically; see "Why a model
  service". It requires a shared secret, validates and size-limits input, and never logs bodies.
  Intel APIs receive only URLs and domains. Model results are cached per message in the user's own
  cache.
* **Spoof-resistant parsing:** only Gmail's own `Authentication-Results` header is trusted.
* **No injection into our UI:** card widgets render a subset of HTML, so every email-derived string
  is escaped. MIME-encoded display names (`=?UTF-8?B?…?=`) are decoded *before* any check, so
  "PayPal" can't hide in base64.
* **No content in logs:** the service logs only counts and latency. On an inference error,
  Transformers.js prints the input tensors, which are token ids that decode back to the email text.
  The service filters `console.error` down to short strings.
* **Supply chain:** dependency versions are pinned (`package-lock.json`). The Docker build downloads
  the model weights and fails unless they match the committed SHA-256 list. Weights are pinned to
  upstream commits, exported by us, and checked against an acceptance set.
* **Secrets:** the service key lives in Secret Manager (Cloud Run) and in the gitignored
  `addon/Secrets.js` (or Script Properties). It's never in the repo.

## Model selection: a finding worth knowing

The model suggested at the start, `urlbert-tiny-v4-malicious-url-classifier`, reports 99.2%
accuracy, but it's **unusable on real email links**. It learned a dataset shortcut: in its Kaggle
training data, benign URLs mostly have no scheme. So `https://www.google.com` scores **99.9%
phishing**, while `paypa1-secure-login.xyz/verify` (no scheme) scores benign. We switched to the
same author's `urlbert-tiny-v4-phishing-classifier`, which was trained on a different dataset and
gets all of our realistic acceptance URLs right. `prepare_models.py` fails if a model regresses on
that set.

It still over-fires on mail-tracking redirects (mailchimp: 0.997) and some SaaS login URLs. That's
why model features get weight 2.0 (they can't flag an email alone) and why links on a short list of
known mail and SaaS infrastructure are skipped for the URL model. The text model rates a real GitHub
password reset as 0.92 phishing, because the wording of transactional mail looks like phishing. The
DMARC-pass reassurance and the corroboration requirement keep that email Safe.

## Known limitations

* **The models run server-side**, so the email's links and opening text leave Google for our service.
  An in-browser alternative exists only as a click-per-email popup or a Chrome extension.
* Cloud Run scales to zero, so the first email after an idle period waits for a cold start (about
  2–3 s measured).
* The text model reads at most 512 tokens (the first 2,000 characters are sent), so for long emails
  only the beginning is scored.
* The models are trained on public datasets and are mostly English. LLM-written phishing evades text
  classifiers (arXiv 2507.07406). Weights are hand-set, not fitted on labeled data.
* Skipping known infrastructure means phishing hosted on legitimate services (Google Forms,
  SharePoint) isn't model-scored. Reputation APIs partly cover this.
* Attachments are judged by name and type only. Nothing is opened, hashed or sandboxed.
* The brand list and the public-suffix handling are small, static approximations.
* "First-time sender" only knows emails this add-on has scanned.
* RDAP covers about 20 common or abused TLDs (e.g. not `.io`). Others show as "not evaluated".
* `UrlFetchApp` has no per-request timeout. A slow intel API delays the card, up to Apps Script's
  limits.
