# Part 1 — Gmail Add-on: Malicious Email Scorer

A Gmail add-on that scores the opened email from 0 to 100, gives a verdict (Safe / Suspicious /
Malicious), and explains it with the signals that contributed most. It combines three layers:
**rules** written in code, **threat intelligence** lookups, and **two small open-source ML models**
(ONNX, run on every email by a small model service).

Design rationale, research and trade-offs: [`../docs/DESIGN.md`](../docs/DESIGN.md).

## How to run the add-on

### Use the deployed add-on

The add-on is installed as a Gmail test deployment on chenlipy@gmail.com. Its model service runs
on Cloud Run (see [What's deployed right now](#whats-deployed-right-now)).

1. Open Gmail as chenlipy@gmail.com. If the browser has several Google accounts, use
   `https://mail.google.com/mail/?authuser=chenlipy@gmail.com`.
2. In the side panel, click the shield icon **Malicious Email Scorer**. The panel is on the right,
   or on the left when Gmail is in a right-to-left language.
3. Open any email. The card shows the score, the verdict and the reasons within 2–3 s. The first
   email after an idle period can take about 10 s while Cloud Run starts.
4. From the card:
   * **All signals:** every signal with its value × weight.
   * **History:** your last 20 scans; no email content is stored.
   * **Settings:** sensitivity, blocklist and trusted list.
   * **Trust sender / Block sender:** a trusted sender is capped at 20, but only when DMARC
     passes. A blocked sender always scores 100.

To try it from another Google account, share the Apps Script project with that account as an
**Editor**. That account then opens the project and clicks **Deploy → Test deployments → Install**.
Test deployments install only for users who can edit the project.

### Install your own copy

You need Node.js ≥ 22, a Google account and a Google Cloud project with billing on (the free tier
covers it). The full steps are in the [run guide](#run-guide):

1. `npm test`, then `cd model-service && npm install && node fetch-models.mjs && npm test`
   ([step 1](#1-run-the-tests)).
2. Deploy the model service to Cloud Run ([step 4](#4-deploy-the-model-service-to-cloud-run)).
3. Create the Apps Script project with clasp, push `addon/`, and install the test deployment
   ([step 5](#5-deploy-the-add-on-gmail-test-deployment)).
4. Run `showIdentityTokenAudience` in the Apps Script editor and set its value on the service
   (step 5.7). Then open Gmail.

## Screenshots

Taken in Gmail (right-to-left layout, so the add-on panel is on the left).

**Malicious: a credential-phishing test email (98/100).**

![A fake "Your password expires today" email scored 98/100, Malicious](docs/screenshots/malicious-password-phish.png)

A test email we sent to ourselves: an "IT Helpdesk" password-expiry lure. Its link text shows
`accounts.google.com`, but the link goes to `accounts-google.verify-session.top`. The
card lists every reason:
* the URL model scores the real destination 100% phishing-like;
* the text model scores the wording 98% phishing-like;
* the link text doesn't match where the link really goes;
* "google" sits in a subdomain of an unrelated domain;
* the email uses pressure wording ("within 24 hours", "expires today").

**Safe: a real Google sign-in email (17/100).**

![A Google "finish setting up" email scored 17/100, Safe](docs/screenshots/safe-google-setup.png)

The text model finds the wording 96% phishing-like, and this is a first-time sender. DMARC proves
the email comes from google.com, which counts as reassurance. The `c.gle` link is on Google's own
domain, so the URL model skips it. That link is what made this email score 60 / Malicious before
the model change (see [Model selection](#model-selection)).

**Safe: legitimate marketing that reads like phishing (15/100).**

![An Educative "$35 credit, log in to apply" email scored 15/100, Safe](docs/screenshots/safe-marketing.png)

"Log in & apply credit" with a deadline is phishing-style wording (text model: 86%). But the
sender is DMARC-verified, and no rule, link or threat-intel signal agrees. A model can't flag an
email on its own.

**All signals: the full breakdown behind a score** (the phishing email above).

<img src="docs/screenshots/all-signals.png" alt="The All signals card for the phishing email: each signal's value times its weight" width="320">

Every signal shows its value × weight:
* URL model 1.00 × 2 = 2
* link text vs. destination 1.00 × 1.5 = 1.5
* suspicious URL 0.90 × 1 = 0.9
* text model 0.98 × 2 = 1.97
* pressure language 0.67 × 0.8 = 0.53

The score is 100 · σ(−3 + Σ). Positive contributions get a ⚠️ and reassuring ones a ✅. Signals
that couldn't be checked are listed as "not evaluated", never as passed.

## Architecture

```
Gmail side panel ◀─ card ─ Apps Script add-on (runs on Google's servers, on every opened email)
                            Extract → rule features ─┐
                            UrlFetchApp.fetchAll ────┼─▶ Safe Browsing, URLhaus, RDAP (threat intel)
                              (one parallel batch)   └─▶ model service (Cloud Run, user's Google ID token)
                                                          Node + Transformers.js + onnxruntime
                                                          url-phishing-classifier (each link) + bert-small (wording)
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

Overrides: your blocklist → 100. Your trusted list → at most 20, but only when DMARC passes (a
forged `From:` on a trusted domain gets no discount). Safe Browsing or URLhaus hit → at least 90,
applied last so no list entry can hide a known-malicious link. A signal that couldn't be checked counts as 0 and is listed as **"not evaluated"**,
never as "passed".

## Implemented features

* **Headers:** SPF / DKIM / DMARC from Gmail's own `Authentication-Results` header. We only read the
  `mx.google.com` header, because senders can add fake ones. Reply-To and Return-Path mismatch.
* **Sender identity:** brand look-alikes (homoglyphs like `paypa1`, `rnicrosoft`, edit distance, brand
  + extra words, brand in a subdomain, punycode), display-name impersonation, first-time sender.
  Brand words count only as whole hyphen-separated tokens, so `purchase.com` isn't "chase" and
  `zoominfo.com` isn't "zoom". The flip side: `paypalsecure.com` (no hyphen) relies on the other signals.
* **Links:** redirect wrappers (`google.com/url?q=`, Outlook Safe Links, Proofpoint `urldefense`,
  `l.facebook.com`, `youtube.com/redirect`) are unwrapped, and every check below runs on the real
  destination. Visible text vs. real destination, raw IPs, `@` tricks, shorteners, high-abuse TLDs,
  free-hosting subdomains, deep subdomains, plain http.
* **Content and attachments:** pressure / credential / payment language, embedded forms and password
  fields, executables, double extensions (`invoice.pdf.exe`), disk images, HTML/SVG attachments,
  macro-enabled Office files.
* **Threat intel:** Google Safe Browsing v4, URLhaus, and domain age via RDAP (registry servers
  called directly), all fetched in parallel and cached for 6 h.
* **ML on every email:** `Project-Bastion/url-phishing-classifier` (86 MB int8) on each link and
  `bert-small-phishing` (29 MB int8) on the subject and body, served by `model-service/` on Cloud Run
  (about 0.1–0.6 s per email). The URL model sees the link's origin and path, with opaque tokens and
  the query removed. It skips links whose string hides the destination (tracking redirects,
  shorteners), and links to a DMARC-verified brand sender's own domains (`c.gle` in Google's mail).
  See [Model selection](#model-selection).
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
  benchmark/          the samples and runner the models were chosen with
models/               (gitignored) the fetched models
test/                 node:test unit + golden tests for the add-on logic
```

## Run guide

### What's deployed right now
| Piece | Where |
|---|---|
| Add-on (test deployment) | Apps Script project `1Qf7lrZstDDzHbq8CZwrQuhW4dFSJtaVbku8lCDRH_IFQNC-B-GUyu61M`, owner chenlipy@gmail.com |
| Model service | Cloud Run `email-scorer-models`, project `email-scorer-22ea74`, us-central1, https://email-scorer-models-1006058827877.us-central1.run.app |
| Model files | Hugging Face, pinned commits, downloaded and checksum-verified at image build (`model-service/fetch-models.mjs`) |

To try it, open Gmail as the project owner and click the shield icon in the right-hand side panel,
then open any email. The card appears within about 2–3 s.

### Prerequisites (to rebuild from scratch)
* Node.js ≥ 22, npm
* A Google account with the Apps Script API turned on: https://script.google.com/home/usersettings
* Google Cloud CLI (`gcloud`) and a GCP project with billing enabled. The usage fits the free tier.

### 1. Run the tests
```bash
npm test
```
```bash
cd model-service && npm install && node fetch-models.mjs && npm test
```
The add-on tests (53) need no dependencies. The model-service tests (10) run the real models
(fetched into `models/`) on the [benchmark](model-service/benchmark/README.md): they fail if the URL
model misses a phishing URL or its AUROC drops below 0.97. They also cover long non-English text,
and the Google ID-token checks with a locally generated key.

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

### 2. (Optional) Change a model
The models come from Hugging Face at the commits pinned in `model-service/fetch-models.mjs`, and
every file must match `model-service/models.sha256`. To try another model, download it into a
separate folder and compare it on the benchmark:
```bash
cd model-service && node benchmark/bench.mjs ../models <dir-with-candidates>
```
To switch, change the commit in `fetch-models.mjs` and the hashes in `models.sha256`, then run the
model-service tests.

### 3. Run the model service locally
```bash
cd model-service && node fetch-models.mjs && SERVICE_KEY=dev-key-change-me MODELS_DIR=../models npm start
```
```bash
curl -s -X POST localhost:7860/score -H "X-Service-Key: dev-key-change-me" -H "Content-Type: application/json" -d '{"urls":["http://paypa1-secure-login.xyz/verify"],"text":"Your account has been suspended. Verify your identity within 24 hours."}'
```
Expected output is about `{"urls":[0.9999],"text":0.98,"ms":…}`. Without the header you get 401.
Locally the shared key is simplest; the deployed service checks each user's Google ID token (step 4).

### 4. Deploy the model service to Cloud Run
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
project (`ID_TOKEN_AUDIENCES`). You get that value in step 5, so deploy with a placeholder that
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
2. Run `showIdentityTokenAudience`, then redeploy the service with the line from step 4, using that
   value instead of `pending`. Keep `--set-secrets SERVICE_KEY=service-key:latest` on this one
   deploy, so the add-on keeps working while the token path is checked.
3. Once cards show model results, remove the shared key from the service:
   ```bash
   gcloud run services update email-scorer-models --region us-central1 --remove-secrets SERVICE_KEY
   ```
   Then delete `MODEL_SERVICE_KEY` from `addon/Secrets.js` or the Script Properties.

### Troubleshooting
| Symptom | Cause / fix |
|---|---|
| Card says "ML models unavailable" | The model service failed or timed out. Check `gcloud logging read 'resource.labels.service_name="email-scorer-models"' --freshness=15m`. Cards don't refresh on their own, so reopen the email. |
| "Authorization required" keeps coming back | Consent went to a different Google account. Authorize from the editor (step 5.6). |
| `clasp create` → "Apps Script API not enabled" | Turn it on at script.google.com/home/usersettings for the *same* account, then wait a few minutes. |
| `gcloud run deploy` → PERMISSION_DENIED during the build | Grant `roles/run.builder` (step 4). |
| Card says "ML models unavailable" and the service logs 401s | `ID_TOKEN_AUDIENCES` is not your project's value (step 5.7), or the user isn't in `ALLOWED_EMAILS`. |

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

## Security decisions

* **Least privilege:** the add-on can read only the message that's open
  (`gmail.addons.current.message.readonly`). It can't search the mailbox. That's why "first-time
  sender" relies on our own scan history rather than a mailbox search, which would need the much
  broader `gmail.readonly` scope.
* **We never visit links from the email.** URLs go only to reputation APIs. Outbound hosts are
  restricted by `urlFetchWhitelist`.
* **Email content sent out is minimal.** The model service gets the links and the first 2,000
  characters of subject and body. That's the price of running models automatically; see "Why a model
  service". It accepts only the user's own Google ID token for this add-on: each user is known and
  can be revoked, and no shared secret sits in the add-on. It validates and size-limits input, and
  never logs bodies.
  Intel APIs receive only URLs and domains. Model results are cached per message in the user's own
  cache.
* **Spoof-resistant parsing:** only Gmail's own `Authentication-Results` header is trusted.
* **No injection into our UI:** card widgets render a subset of HTML, so every email-derived string
  is escaped. MIME-encoded display names (`=?UTF-8?B?…?=`) are decoded *before* any check, so
  "PayPal" can't hide in base64.
* **No content in logs:** the service logs only counts and latency. On an inference error,
  Transformers.js prints the input tensors, which are token ids that decode back to the email text.
  The service filters `console.error` down to short strings.
* **Supply chain:** dependency versions are pinned (`package-lock.json`). Model weights have one
  source: Hugging Face at pinned commits. The Docker build downloads them and fails unless every file
  matches the committed SHA-256 list. They are not in git.
* **Secrets:** API keys live in the gitignored `addon/Secrets.js` or Script Properties, never in the
  repo. The Safe Browsing key is sent in a header, not the URL, so it can't leak through logged
  URLs.

## Model selection

### How we choose a model

1. **Hard requirements first.** It must run on CPU in the model service: int8 ONNX in
   Transformers.js, a 1 GiB Cloud Run instance, and an image small enough for the free tier. It must
   take tens of milliseconds per item, because a card waits for every URL in the email. Weights
   must be ONNX (data, not pickled code) under a permissive license (Apache-2.0 / MIT), and
   pinnable to a Hugging Face commit with a SHA-256 for every file.
2. **Shortlist candidates** from Hugging Face: phishing email and URL classifiers, by downloads and
   recency, keeping those that ship ONNX or can be exported.
3. **Ignore published accuracy.** Model cards report scores on test splits of the same public
   corpora they were trained on, and those corpora are not our mail. One example: the URL model
   first suggested to us, `urlbert-tiny-v4-malicious-url-classifier`, reports 99.2% accuracy. It
   learned a dataset shortcut (benign URLs in its Kaggle data mostly have no scheme), so
   `https://www.google.com` scores **99.9% phishing**.
4. **Judge every candidate on our own benchmark** (below), in the runtime the service uses and on
   exactly the input the add-on sends. We read every miss and false alarm, not just the totals.
5. **Test the input as well as the model.** How a URL is fed in moved the results more than which
   model read it (see the URL table).
6. **Decide in this order:**
   * **False alarms on legitimate transactional mail.** These are what users see and stop
     trusting.
   * **Catch rate on the phishing that only this model can see:** link-less BEC for the text model,
     hacked-site and cloud-storage phishing for the URL model. Rules and threat intel cover the
     rest.
   * **Size and latency.**
7. **Keep it as a gate.** `model-service/test.mjs` runs the chosen models on the benchmark and fails
   if they regress.

A model output never flags an email on its own (weight 2.0, see [Scoring](#scoring)), so a model's
remaining false alarms only matter when another signal agrees.

### The benchmark

[`model-service/benchmark/`](model-service/benchmark/README.md) holds 29 legitimate and 23 phishing
emails, and 37 legitimate and 36 phishing URLs, all hand-written to match what the add-on sends
(subject + body, link URLs after redirect unwrapping).

* **Legitimate side:** mostly transactional mail, such as sign-in alerts, receipts, resets, invites
  and tracking links with opaque tokens, plus Hebrew emails. Public phishing corpora mostly lack
  these, and they are where our first models failed. Google's "finish setting up your Linux" email
  scored 60 / Malicious: its `c.gle` link got 0.996 and its wording 0.96.
* **Phishing side:** current lures, including link-less BEC, gift-card and payroll scams, and URL
  tricks, including phishing on hacked sites and cloud storage.

It is small and biased: good for comparing candidates on our kind of mail and catching regressions,
not a measure of real-world accuracy. Run it with:

```bash
cd model-service && node fetch-models.mjs && node benchmark/bench.mjs ../models <dir-with-candidates>
```

### Results (2026-12-31)

AUROC is how well the scores rank phishing above legitimate. FP is the share of legitimate items
flagged and TP the share of phishing caught, at threshold 0.8.

| URL model, input | AUROC | FP | TP | ms/URL | Size |
|---|---|---|---|---|---|
| urlbert-tiny-v4-phishing, full URL (before) | 0.897 | 30% | 92% | 6 | 4.7 MB |
| urlbert-tiny-v4-phishing, tokens stripped | 0.950 | 19% | 92% | 8 | 4.7 MB |
| Project-Bastion/url-phishing-classifier, full URL | 0.923 | 27% | 97% | 28 | 86 MB |
| Project-Bastion, origin only | 0.951 | 8% | 86% | 25 | 86 MB |
| **Project-Bastion, tokens stripped (in use)** | **0.981** | 22% | **100%** | 27 | 86 MB |

| Text model | AUROC | FP | TP | ms/email | Size |
|---|---|---|---|---|---|
| **onnx-community/bert-small-phishing-ONNX (in use)** | 0.813 | 24% | 65% | 6 | 29 MB |
| Project-Bastion/phishing-email-classifier | 0.829 | 24% | 70% | 49 | 86 MB |
| cybersectony/phishing-email-detection-distilbert_v2.4.1 | 0.763 | 48% | 83% | 14 | 68 MB |
| min(bert-small, Bastion): both must agree | 0.903 | 7% | 39% | 55 | 115 MB |

What we chose, and why:

* **URLs: Project-Bastion's classifier, fed the URL with its tokens stripped.**
  * Both URL models reacted to opaque tokens (ids, tracking blobs), not to phishing: every tracking
    link scored ~1.0, even on `google.com`. So the service scores the origin and the path, with
    tokens collapsed and no query (`model-service/url-input.mjs`).
  * Origin-only input has the fewest false alarms, but it misses phishing on hacked sites and cloud
    storage, where only the path gives it away.
  * Its remaining false alarms are mostly links the add-on doesn't send to the model: mail tracking
    redirects, shorteners, and a DMARC-verified brand sender's own domains (`c.gle` in Google's
    mail).
* **Text: we kept bert-small.**
  * No candidate handled legitimate transactional mail well.
  * Bastion's email model flags all Hebrew mail (it is English-only) and misses the link-less BEC,
    gift-card, payroll and invoice-change scams, where the text model is the only signal.
  * Requiring both models to agree cuts false alarms to 7%, but it misses those same scams.
* **Trust.** The Project-Bastion models are new (November 2026, few downloads), so their published
  numbers count for nothing here. The choice rests on this benchmark, and the files are pinned to a
  commit and checked against `model-service/models.sha256`.

Full per-sample results: [`model-service/benchmark/README.md`](model-service/benchmark/README.md).

## Known limitations

* **The models run server-side**, so the email's links and opening text leave Google for our service.
  An in-browser alternative exists only as a click-per-email popup or a Chrome extension.
* Cloud Run scales to zero, so the first email after an idle period waits for a cold start (about
  2–3 s measured).
* The text model reads at most 512 tokens (the first 2,000 characters are sent), so for long emails
  only the beginning is scored.
* The models are trained on public datasets and are mostly English. The text model still flags
  about a quarter of legitimate transactional mail, and no candidate did better (see
  [Model selection](#model-selection)), so it can't flag an email without a second signal.
  LLM-written phishing evades text classifiers (arXiv 2507.07406). Weights are hand-set, not fitted
  on labeled data.
* Skipping known infrastructure means phishing hosted on legitimate services (Google Forms,
  SharePoint) isn't model-scored. Reputation APIs partly cover this.
* Attachments are judged by name and type only. Nothing is opened, hashed or sandboxed.
* The brand list and the public-suffix handling are small, static approximations.
* "First-time sender" only knows emails this add-on has scanned.
* RDAP covers about 20 common or abused TLDs (e.g. not `.io`). Others show as "not evaluated".
* `UrlFetchApp` has no per-request timeout. A slow intel API delays the card, up to Apps Script's
  limits.
