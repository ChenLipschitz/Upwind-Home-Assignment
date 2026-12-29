# Part 1 — Gmail Add-on: Malicious Email Scorer

A Gmail add-on that scores the opened email from 0 to 100, gives a verdict (Safe / Suspicious /
Malicious), and explains it with the signals that contributed most. It combines three layers:
**rules** written in code, **threat intelligence** lookups, and **two small open-source ML models
that run in the user's own browser**.

Design rationale, research and trade-offs: [`../docs/DESIGN.md`](../docs/DESIGN.md).

## Architecture

```
Gmail side panel ◀─ card ─ Apps Script add-on (runs on Google's servers)
                            Extract → rule features → threat intel → Scoring → card
                            ▲                         (Safe Browsing, URLhaus, RDAP)
                            │ google.script.run (only scores come back)
"Deep scan on this device" → overlay window = this project's web app (scan.html)
                            Transformers.js + ONNX Runtime (WASM) in the user's browser
                            urlbert-tiny (links) + bert-small-phishing (wording)
```

* **Instant score**, computed automatically when an email opens: rules plus threat intel.
* **Deep scan**, one click: the overlay runs both models locally, saves only the numbers, closes,
  and the card reloads with the full score. A card add-on can't run JavaScript in Gmail, so the
  overlay is how we keep the ML on the user's device (DESIGN.md §2).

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
* **On-device ML:** `urlbert-tiny-v4-phishing-classifier` (4.7 MB int8) and `bert-small-phishing`
  (29 MB int8) via Transformers.js, about 20 ms per input on WASM.
* **User controls:** block or trust a sender or domain, sensitivity (low / normal / high), history of
  the last 20 scans with no content stored, and "N earlier non-safe emails from this domain".
* **Explanation:** top reasons with concrete evidence, reassuring signals, and an "All signals" card
  with value × weight for every feature.

## APIs used

| API | Why |
|---|---|
| Apps Script `CardService`, `GmailApp` (current-message scope) | UI and reading the opened message |
| `PropertiesService` (user), `CacheService` (user/script) | settings, history, scan handoff, intel cache |
| `HtmlService` web app + `google.script.run` | the deep-scan page and its authenticated callback |
| `UrlFetchApp.fetchAll` | parallel intel lookups |
| Google Safe Browsing v4 `threatMatches:find` | known phishing/malware URLs (needs an API key) |
| URLhaus `/v1/url/` (abuse.ch) | known malware-distribution URLs (needs a free Auth-Key) |
| RDAP (registry servers from the IANA bootstrap) | domain registration date |
| Transformers.js 4.3.2 + onnxruntime-web (jsDelivr, SRI-pinned) | running the ONNX models in the browser |

## Project layout

```
addon/                Apps Script project (pushed with clasp)
  appsscript.json     scopes, triggers, urlFetchWhitelist, web app settings
  Parse.js            headers, addresses, domains, links          ┐ pure,
  Features.js         rule / intel / model features              │ unit-tested
  Scoring.js          weights, sigmoid, overrides, explanation   ┘ in Node
  Extract.js          GmailMessage → email object
  Intel.js            Safe Browsing, URLhaus, RDAP
  Settings.js         lists, sensitivity, history (UserProperties)
  Cards.js, Main.js   UI and triggers / actions
  ScanApi.js          deep-scan handoff (doGet, getScanPayload, saveModelScores)
  scan.html           in-browser deep scan (Transformers.js)
scripts/prepare_models.py   export + quantize + verify the models
models/               the prepared models (static files, served from MODEL_HOST)
dev/                  local harness for scan.html (google.script stand-in)
test/                 node:test unit + golden tests
```

## Running it

### Tests (no dependencies)
```bash
npm test
```
Golden emails must land in their expected band (instant / deep):

| Email | Instant | Deep |
|---|---|---|
| Newsletter with mailchimp tracking + bit.ly | 8 Safe | 24 Safe |
| Real GitHub password reset (text model says 0.92) | 4 Safe | 20 Safe |
| PayPal look-alike + DMARC fail + mismatched link | 100 Malicious | 100 Malicious |
| CEO-fraud from gmail.com, Reply-To to outlook.com, no links | 38 Suspicious | 81 Malicious |
| `.docm` invoice from an unauthenticated new sender | 68 Malicious | 92 Malicious |
| Colleague's lunch note | 2 Safe | 2 Safe |

### Deep-scan page locally
```bash
npm run dev
```
Then open `http://localhost:8787/?scan=dev`.

### Prepare the models (already done; output is in `models/`)
```bash
python -I scripts/prepare_models.py
```
Needs `torch transformers onnx onnxruntime onnxscript`. The script exports urlbert to ONNX, quantizes
it to int8, checks it against PyTorch, and runs an acceptance set (see "Model selection" below).

### Deploy to Gmail (test deployment)
1. Turn on the Apps Script API: https://script.google.com/home/usersettings
2. Log in and create the project:
   ```bash
   npx clasp login
   ```
   ```bash
   npx clasp create --type standalone --title "Malicious Email Scorer" --rootDir addon
   ```
   Then merge `filePushOrder` from `.clasp.json.example` into the generated `.clasp.json`.
3. Push the code:
   ```bash
   npx clasp push -f
   ```
4. In the Apps Script editor, go to **Deploy → New deployment → Web app**. Choose "Execute as: User
   accessing the web app" and "Who has access: Anyone with a Google account". Copy the `/exec` URL.
5. Set these in **Project Settings → Script properties**:
   * `SCAN_WEB_APP_URL`: the `/exec` URL from step 4
   * `MODEL_HOST`: a public HTTPS base URL serving `models/`, e.g. `https://<user>.github.io/<repo>/part1-gmail-addon/models/`
   * `SAFE_BROWSING_API_KEY` (optional), `URLHAUS_AUTH_KEY` (optional)
6. Go to **Deploy → Test deployments → Gmail add-on → Install**, then open Gmail.

**Model hosting:** the model files are static. Any HTTPS host that sends
`Access-Control-Allow-Origin: *` works (GitHub Pages, a Hugging Face model repo with
`MODEL_PATH_TEMPLATE={model}/resolve/main/`, a bucket).

## Security decisions

* **Least privilege:** the add-on can read only the message that's open
  (`gmail.addons.current.message.readonly`). It can't search the mailbox. That's why "first-time
  sender" relies on our own scan history rather than a mailbox search, which would need the much
  broader `gmail.readonly` scope.
* **We never visit links from the email.** URLs go only to reputation APIs. Outbound hosts are
  restricted by `urlFetchWhitelist`.
* **Email text stays with Google and the user.** The deep scan runs in the user's browser, and only
  probabilities come back. Intel APIs receive URLs and domains, never content. Nothing is logged.
* **Spoof-resistant parsing:** only Gmail's own `Authentication-Results` header is trusted.
* **No injection into our UI:** card widgets render a subset of HTML, so every email-derived string
  is escaped. The scan page builds its result table with `textContent`.
* **Deep-scan handoff:** the overlay URL carries only a random, 10-minute, single-use scan id. The
  payload lives in the *user's* cache, and the web app runs as the accessing user, so nobody else can
  read or write it. Returned scores are validated for shape and range.
* **Supply chain:** the Transformers.js and onnxruntime versions are pinned and checked with SRI
  (import-map `integrity`). Model weights are pinned to commits, exported by us, and checked against
  an acceptance set.
* **Secrets:** API keys live in Script Properties, server-side only.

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

* **Deep scan needs a click.** The card platform can't run models automatically.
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
* Scores from the deep scan come from the user's browser, so a user can tamper with their own result.
