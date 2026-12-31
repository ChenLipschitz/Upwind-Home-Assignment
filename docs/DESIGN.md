# Part 1 — Gmail Add-on: Malicious Email Scorer — Design

> Status: implemented. **The models now run on every email via a model service (§15)**. §2–§3
> describe the original click-to-scan, in-browser design, kept for the reasoning. §14–§15 list what
> changed and why.
> Audience: software engineers who aren't security specialists.

## 1. Goal

When a user opens an email in Gmail, a side panel shows:

1. A **maliciousness score** from 0 to 100 and a **verdict**: Safe, Suspicious or Malicious.
2. **Why**, as the 3–5 signals that contributed most, each with concrete evidence. For example:
   *"Link text says `paypal.com` but points to `paypa1-login.xyz`."*
3. **Controls**: block or trust the sender, adjust the sensitivity, and view the scan history.

The score combines three kinds of evidence into one **weighted feature vector**:

| Kind | Examples | Strength | Weakness |
|---|---|---|---|
| **Rules** (our code) | SPF/DKIM/DMARC failures, Reply-To mismatch, lookalike domains, risky attachments | Deterministic, explainable, cheap | Brittle against new tricks |
| **ML models** (small open-source models, run in the user's browser) | URL classifier, email-text classifier | Generalize to unseen phishing wording and URLs | Opaque, trained on public data, can be evaded |
| **Threat intel** (external reputation) | Google Safe Browsing, URLhaus, domain age | High precision for known-bad items | Misses brand-new campaigns |

Related work (§9) shows that no single layer is enough. Models degrade on LLM-rewritten phishing,
rules are brittle, and blocklists lag behind new campaigns. So we combine all three.

## 2. Key constraint and how we handle it

**A Gmail add-on can't run JavaScript in the user's browser.** The add-on UI is built from *cards*
that Google renders, and the add-on code (Apps Script) runs on Google's servers
([Workspace add-on restrictions](https://developers.google.com/workspace/add-ons/guides/workspace-restrictions)).

We still want the ML models to run **in the user's browser**, for privacy (the email text never goes
to a third-party ML server) and for zero hosting cost. Google lets a card button open a URL in an
**overlay window** and **reload the card when that window closes**
([`OpenLink`](https://developers.google.com/apps-script/reference/card-service/open-link) with
`OpenAs.OVERLAY` and [`OnClose.RELOAD`](https://developers.google.com/apps-script/reference/card-service/on-close)).
We use that window as an on-device "deep scan" page that runs the models with
[Transformers.js](https://huggingface.co/docs/transformers.js) (ONNX Runtime on WASM).

The result is a **two-stage score**:

| Stage | When | What runs | Where |
|---|---|---|---|
| **1. Instant score** | Automatically, when the email opens | Rules + threat intel + scoring | Apps Script (Google) |
| **2. Deep scan** | User clicks "Deep scan on this device" | URL model + text model | User's browser (overlay window) |

The card always labels which stage a score comes from.

## 3. Architecture

```
User's Chrome                       Google (our Apps Script project)              External APIs
─────────────                       ────────────────────────────────              ─────────────
Gmail side panel  ◀── card ──────── Card add-on (contextual trigger: message open)
                                     1. Extract: headers, From/Reply-To/Return-Path,
                                        links (href + visible text), body text,
                                        attachment metadata (name, type, size)
                                     2. Rule features
                                     3. Threat intel (parallel, with timeouts) ───▶ Safe Browsing v4
                                                                                   URLhaus
                                                                                   RDAP (domain age)
                                     4. Scoring engine → score, verdict, reasons
                                     5. User lists + history (UserProperties)

[Deep scan on this device] ── OpenLink(OVERLAY, OnClose.RELOAD) ──▶ scan.html (HtmlService web app,
                                                                     same Apps Script project)
Overlay window (runs in the user's browser):
  a. google.script.run.getScanPayload(scanId)   → { urls[], subject, body (≤ 2,000 chars) }
  b. Transformers.js loads the models (cached by the browser after the first scan)
       • urlbert-tiny  → P(malicious) per URL
       • bert-small-phishing → P(phishing) for subject + body
  c. google.script.run.saveModelScores(scanId, scores)   → only numbers go back
  d. window.close()
Card reloads ──▶ trigger finds the model scores for this message → full score with all features
```

### Handoff between the card and the scan page
- When the card renders, it creates a random `scanId` and stores the scan payload in the user's
  `CacheService` (per-user, 10-minute TTL).
- The overlay URL carries **only the `scanId`**, never any email content.
- The scan page is served by the **same** Apps Script project (`doGet` → HtmlService). It calls server
  functions through `google.script.run`, which is already authenticated as the current user, so there
  are no tokens, no CORS setup, and no separate backend.
- `saveModelScores` validates its input: the `scanId` must exist and belong to this user, the keys must
  be the expected ones, and every value must be a number in [0, 1]. The scores come from the user's own
  browser, so tampering only affects that user's own result. We accept that risk and document it.

### Why no backend server?
A backend is allowed, but it isn't needed: Apps Script can make the intel calls, and the user's browser
can run the models. Leaving it out removes a hosting component, an auth boundary, and a copy of
users' email content.

## 4. Feature vector and weights

Each feature is normalized to **f ∈ [0, 1]**, where 0 means no evidence and 1 means strong evidence.
Each has a weight **w**. The weights live in **one config object** (`Scoring.js`), so they're easy to
review and tune.

| # | Group | Feature | Source | w | Notes |
|---|---|---|---|---|---|
| 1 | Auth | SPF fail / softfail | rule | 1.5 | Parsed from `Authentication-Results` (added by Gmail) |
| 2 | Auth | DKIM fail | rule | 1.5 | |
| 3 | Auth | DMARC fail | rule | 2.0 | Strongest auth signal: the From domain itself is unverified |
| 4 | Identity | Reply-To domain ≠ From domain | rule | 1.2 | Classic BEC pattern; sometimes legitimate (mailing tools) |
| 5 | Identity | Return-Path domain ≠ From domain | rule | 0.6 | Weak: common for ESPs |
| 6 | Identity | Display-name impersonation | rule | 1.5 | Name contains a brand or an email address that doesn't match the real domain |
| 7 | Identity | Lookalike sender domain | rule | 2.5 | Edit distance ≤ 2, homoglyphs, or punycode vs a brand list (`paypa1.com`, `rnicrosoft.com`) |
| 8 | Identity | First-time sender | rule | 0.5 | Not seen in this add-on's own scan history (a mailbox search would need the broad `gmail.readonly` scope) |
| 9 | Links | Visible link text domain ≠ actual href domain | rule | 1.5 | |
| 10 | Links | Suspicious URL structure | rule | 1.0 | Max over: raw IP host, `@` in URL, shortener, risky TLD, > 4 subdomains |
| 11 | Links | **URL model** (urlbert-tiny-v4-phishing as planned; now `Project-Bastion/url-phishing-classifier`, see §14): max P(phishing) over links, skipping known mail/SaaS infrastructure | model | 2.0 | Deep scan only |
| 12 | Links | Newly registered domain (< 30 days) | intel | 1.5 | RDAP |
| 13 | Content | Urgency / credential / payment language | rule | 0.8 | Keyword count, scaled and capped at 1 |
| 14 | Content | **bert-small-phishing**: P(phishing) on subject + body | model | 2.0 | Deep scan only |
| 15 | Content | HTML form or password field in body | rule | 1.0 | Hidden text was dropped: every newsletter preheader uses it |
| 16 | Attachments | Dangerous attachment | rule | 2.5 | Executable/script/ISO/HTML, double extension (`invoice.pdf.exe`), macro Office (`.docm`, `.xlsm`) |
| 17 | Intel | Safe Browsing or URLhaus hit | intel | 3.0 | Also an override (≥ 90), see below |
| 18 | Auth | **Reassuring:** DMARC pass for an organizational (non-freemail) domain | rule | −1.0 | Proves who sent it. Gmail.com passing DMARC proves nothing, so it gets no bonus |

### Why these weights
With the bias at −3, one feature alone reaches Suspicious (score ≥ 30) only if its weight is above
about 2.15. That gives us a simple, explainable rule for the tiers:

- **2.5–3.0, near-conclusive:** enough alone to reach Suspicious. Look-alike sender domain, dangerous
  attachment, threat-intel hit.
- **2.0, strong but sometimes legitimate, or uncalibrated:** they need a second signal to agree. DMARC
  fail (mail forwarding breaks it), and **both ML models**. In testing, the URL model scored a
  mailchimp tracking link 0.997, and the text model rated a real GitHub password reset 0.92.
- **0.5–1.5, common in legitimate mail:** Return-Path mismatch (every newsletter), first-time sender,
  Reply-To mismatch.
- **Negative, reassuring evidence:** what a learned logistic model would also produce.

The weights are hand-set starting points, informed by the literature: header and authentication
results carry about 45% of the influence in header-analysis studies (§9). The formula *is* a
logistic model, so weights fitted on labeled data drop straight in.

## 5. Scoring

```
z     = b + Σ wᵢ · fᵢ          (b = −3)
score = round(100 · σ(z))      σ(z) = 1 / (1 + e^(−z))
```

**Why a sigmoid instead of a plain sum?** It squashes the result into 0–100, and the bias of −3 means
**one weak signal can't produce a high score**, while several strong signals saturate it quickly.

**Overrides**, applied after the formula and always shown to the user:

| Condition | Effect |
|---|---|
| Sender or domain on the user's **blocklist** | score = 100 |
| Sender or domain on the user's **allowlist**, and DMARC passes | score = min(score, 20), shown as "trusted by you" |
| Any URL flagged by **Safe Browsing or URLhaus** | score = max(score, 90), applied last |

**Verdict bands:** `0–29 Safe` · `30–59 Suspicious` · `60–100 Malicious`. The sensitivity setting (low,
normal, high) moves the band thresholds by ±10.

**Missing signals** contribute 0: no deep scan yet, an intel API timed out, or no links. They are
listed as **"not evaluated"**, never shown as "passed". A score is only as complete as its evidence.

### Worked examples (actual output of the golden tests, `npm test`)

| Email | Instant | Deep (models added) |
|---|---|---|
| Newsletter: mailchimp tracking link, bit.ly, ESP bounce address | 8 Safe | 24 Safe |
| Real GitHub password reset (text model: 0.92 phishing) | 4 Safe | 20 Safe |
| PayPal look-alike `paypa1.com`, DMARC fail, link text ≠ destination | 100 Malicious | 100 Malicious |
| CEO fraud from gmail.com, Reply-To to outlook.com, "wire transfer", no links | 38 Suspicious | 81 Malicious |
| `Invoice_4471.docm` from an unauthenticated first-time sender | 68 Malicious | 92 Malicious |
| Colleague's lunch note | 2 Safe | 2 Safe |

The CEO-fraud row is why we use models at all. Business email compromise has no bad links or
attachments, so the rules alone can only flag it as Suspicious. The text model catches the intent.
The GitHub row shows why models don't decide alone.

## 6. Explanation (the card)

```
┌───────────────────────────────────────┐
│ ⚠ MALICIOUS — 95/100   (instant scan) │
│ Top reasons                            │
│ • Sender domain "paypa1.com" imitates  │
│   paypal.com                           │
│ • DMARC failed: the sender's domain    │
│   did not authenticate this email      │
│ • Link text shows paypal.com but leads │
│   to paypa1-login.xyz                  │
│ Not evaluated: ML models (run deep     │
│ scan)                                  │
│ [Deep scan on this device]             │
│ [Block sender] [Trust sender]          │
│ ▸ All signals   ▸ History   ▸ Settings │
└───────────────────────────────────────┘
```
- Reasons are the features with the largest `wᵢ·fᵢ`, written in plain English with evidence.
- "All signals" expands to the full feature table, including signals that passed and ones not
  evaluated.

## 7. User controls and history
- **Blocklist / allowlist** of sender addresses and domains, set from card buttons and stored in
  `PropertiesService.getUserProperties()`, which is private to each user.
- **Sensitivity**: low, normal or high (moves the verdict bands).
- **History**: the last 20 scans (time, sender, score, verdict). No subjects or bodies are stored.
  Shown in a history card and used as context ("You've received 3 suspicious emails from this domain").

## 8. Security of the add-on itself

Security tooling must not become an attack surface.

| Risk | Mitigation |
|---|---|
| Over-broad access to the mailbox | Minimal OAuth scopes: `gmail.addons.current.message.readonly` (only the opened message), `gmail.addons.execute`, `script.external_request` |
| Add-on reaches out to attacker infrastructure (SSRF, tipping off the sender, drive-by) | **We never fetch or open URLs from the email.** We only send them to reputation APIs and look up domains via RDAP. `urlFetchWhitelist` in the manifest restricts outbound calls to those APIs. |
| Email content leaking to third parties | Only URLs and domains go to intel APIs. The body is processed in Apps Script and in the user's own browser. Nothing is logged. |
| API key exposure | Safe Browsing and URLhaus keys live in Script Properties, server-side only, and never reach the scan page |
| Malicious content rendered in the card (UI spoofing) | Card text widgets render a subset of HTML (`<a>`, `<b>`, `<font>`), so every email-derived string is HTML-escaped and truncated. The scan page renders results with `textContent`. |
| Scan page abused or opened by others | `openLinkUrlPrefixes` allows only our web-app URL. The `scanId` is random and short-lived and only works for the user who created it. |
| Supply chain (CDN script, model files) | Transformers.js and onnxruntime-web are pinned and checked with SRI (import-map `integrity`). Model weights are pinned to commits, exported by us, and checked against an acceptance set. A CSP meta tag isn't used: HtmlService injects Google's own scripts into the page, and a CSP would block them. |
| Apps Script execution limits | Intel calls run in parallel (`UrlFetchApp.fetchAll`) and are cached 6 h per URL/domain. Any failure → "not evaluated". `fetchAll` fails as a whole on one network error, so the core signals (models, Safe Browsing) are then retried alone. `UrlFetchApp` has no per-request timeout, so a slow API delays the card. |

## 9. Related work and models (research summary)

### Models we plan to use
| Model | Size / License | Labels / Metrics (from model card) | Use |
|---|---|---|---|
| [CrabInHoney/urlbert-tiny-v4-malicious-url-classifier](https://huggingface.co/CrabInHoney/urlbert-tiny-v4-malicious-url-classifier) | 3.7M params, 14.8 MB, Apache-2.0 | benign / defacement / malware / phishing; acc 0.992 on Kaggle Malicious URLs | **Rejected after testing:** dataset shortcut, see §14 |
| [CrabInHoney/urlbert-tiny-v4-phishing-classifier](https://huggingface.co/CrabInHoney/urlbert-tiny-v4-phishing-classifier) | 3.7M params, Apache-2.0 | benign / phishing; trained on ealvaradob/phishing-dataset | **URL model used.** We export it to ONNX and quantize to int8 (4.7 MB) |
| [onnx-community/bert-small-phishing-ONNX](https://huggingface.co/onnx-community/bert-small-phishing-ONNX) | BERT-small, MIT | Phishing vs. benign text; F1 0.969 on `David-Egea/phishing-texts` | Text model. Already Transformers.js-ready |
| [cybersectony/phishing-email-detection-distilbert_v2.4.1](https://huggingface.co/cybersectony/phishing-email-detection-distilbert_v2.4.1) | 67M, Apache-2.0 | Acc 99.6% (self-reported); label mapping is ambiguous | Fallback only. A [WebGPU Transformers.js demo](https://huggingface.co/spaces/HarbourSOFT/Phishing-Email-Detection-WebGPU/blob/main/index.html) shows it running in the browser |

### Papers
- **PhishLang** (NDSS 2026, [arXiv 2408.05667](https://arxiv.org/abs/2408.05667)): MobileBERT running
  **fully client-side** in a Chromium extension, with up to 7× less memory than comparable models and
  over 91% zero-day detection. It's the precedent for running our models in the browser.
- **Improving Phishing Email Detection of Small LLMs** ([arXiv 2505.00034](https://arxiv.org/abs/2505.00034)):
  ~3B-parameter models do poorly out of the box and need fine-tuning. Model size alone doesn't solve it.
- **Quantized LLMs vs Classical Models** ([arXiv 2507.07406](https://arxiv.org/abs/2507.07406)):
  LLM-rephrased phishing significantly degrades both ML and LLM detectors. This is why we don't rely
  on models alone.
- **SoK: Reexamination of Phishing Research** ([arXiv 1911.00953](https://arxiv.org/pdf/1911.00953)):
  a taxonomy of header vs. body features and evaluation pitfalls.
- **Email header analysis** ([MJCA](https://ejournal.um.edu.my/index.php/mjca/article/download/64877/19980/198494)):
  an additive point-based threat score. SPF, DKIM and DMARC account for about 45% of the
  classification influence.
- **USPTO 10404745** ([patent](https://image-ppubs.uspto.gov/dirsearch-public/print/downloadPdf/10404745)):
  the final score combines header, link and text sub-scores, the same grouping as our feature table.

### Open-source projects
- [ThePhish](https://github.com/emalderson/ThePhish): extracts observables, sends them to
  TheHive/Cortex analyzers, and aggregates their verdicts. Same idea as our intel layer, at SOC scale.
- [Phishiphy](https://github.com/Swacky1/Phishiphy): a Chrome extension with a local 0–100 score,
  high/medium/low verdict and an evidence list. Similar UX.
- [PhishGuard](https://github.com/Doumit04/PhishGuard): 11 heuristic rules plus VirusTotal, a hybrid
  rules-and-intel pattern.

## 10. Planned repo layout

```
part1-gmail-addon/
  addon/                      # Apps Script project (deployed with clasp)
    appsscript.json           # scopes, triggers, urlFetchWhitelist, openLinkUrlPrefixes
    Main.js                   # contextual trigger, card entry points
    Extract.js                # message → normalized email object
    Features.js               # rule features (pure functions)
    Intel.js                  # Safe Browsing, URLhaus, RDAP (fetchAll + timeouts)
    Scoring.js                # weights, sigmoid, overrides, explanations (pure)
    Cards.js                  # CardService UI
    Settings.js               # block/allow lists, sensitivity, history
    ScanApi.js                # doGet, getScanPayload, saveModelScores
    scan.html                 # deep-scan page (Transformers.js)
  scripts/export_urlbert_onnx.py   # optimum ONNX export + int8 quantization
  test/                       # vitest: Features + Scoring on fixture emails
  README.md
docs/DESIGN.md                # this document
```
`Features.js` and `Scoring.js` are pure functions with no Apps Script APIs, so they are unit-tested in
Node.

## 11. Risks to spike first

1. **Transformers.js inside the HtmlService sandbox.** Apps Script web apps are served in a sandboxed
   iframe, and we need to confirm that WASM and model downloads work there. *Fallback:* host
   `scan.html` as a static page on GitHub Pages and talk to the Apps Script web app with `fetch`.
2. **Card reload after the overlay closes.** Google notes that a COOP header on the opened page
   prevents the reload. *Fallback:* a "Refresh score" button on the card.
3. **First-scan download** of about 20 MB of models. The browser caches them afterwards. Documented in
   the UI ("first scan may take a few seconds").

## 12. Known limitations
- The model stage needs a click and can't run automatically, because of the card platform.
- The models are trained on public datasets, not on the target organization's mail, and are mostly
  English. LLM-written phishing can evade them.
- The weights are heuristic until they're calibrated on labeled data.
- Attachments are judged by metadata only. There is no sandbox detonation or content scanning.
- Model scores come from the user's browser, so a user could tamper with their own result.
- The brand list for lookalike detection is static and small.
- Apps Script quotas (UrlFetch calls per day, 30 s execution) limit throughput.

## 13. Verification plan
1. **Unit tests** (`vitest`) for each rule feature and for the scoring math.
2. **Golden tests** on fixture emails, each of which must land in the expected band: a benign
   newsletter (Safe), a PayPal lookalike (Malicious), a Reply-To BEC (Suspicious, then Malicious after
   the deep scan), and a `.docm` attachment (Malicious).
3. **Model spike**: load both models in the scan page and log the load time and per-inference latency.
   The target is under 300 ms per inference on WASM.
4. **End-to-end in Gmail**: `clasp push`, then a test deployment. Check the instant score, deep scan,
   close and reload, the final score and reasons, the block/trust buttons, and the history.

## 14. Changes during implementation

| Planned | Built | Why |
|---|---|---|
| `urlbert-tiny-v4-malicious-url-classifier` | `urlbert-tiny-v4-phishing-classifier` | The malicious-url model learned a dataset shortcut: any URL with `https://` or `www.` scores ~0.999 phishing (google.com included), while scheme-less phishing scores benign. Real email links always have a scheme. The phishing classifier (different training set) passed our acceptance set. (It was later replaced too, see the next rows; the model-service tests now fail on such a regression.) |
| Models weighted 2.5 | 2.0, links on known mail/SaaS infrastructure skipped | Both models over-fire on legitimate mail (tracking redirects 0.997, password-reset wording 0.92). At 2.0 a model needs a second signal to agree before it flags anything. |
| — | Reassuring feature: DMARC pass for a non-freemail domain, −1.0 | Keeps legitimate transactional mail Safe despite phishing-like wording. |
| `urlbert-tiny-v4-phishing-classifier` on the full URL | `Project-Bastion/url-phishing-classifier` on origin + path, tokens collapsed; skipped for shorteners and a DMARC-verified brand sender's own domains | A real Google email scored 60/Malicious: URL models fire on opaque tokens (`c.gle/ANiao5…` 0.996), not on phishing. Chosen on our own benchmark (`part1-gmail-addon/model-service/benchmark/`): AUROC 0.897 → 0.981, all phishing URLs caught. No text model beat bert-small, so it stays. Weights now come from Hugging Face at pinned commits (SHA-256 checked) instead of git + GitHub Pages. |
| First-time sender via `GmailApp.search` | Our own scan history | The search needs the broad `gmail.readonly` scope. We keep least privilege (current message only). |
| Hidden-text signal | Dropped | Every newsletter preheader uses hidden text. |
| RDAP via rdap.org | Registry servers directly (IANA bootstrap snapshot, ~20 TLDs) | rdap.org rate-limited quickly (HTTP 429) and doesn't cover some TLDs. Direct servers can be allowlisted precisely in `urlFetchWhitelist`. |
| Strict CSP on scan page | SRI-pinned import map | See §8. |
| WebGPU onnxruntime | CPU-only WASM bundle | Half the download (14 MB vs 27 MB). Inference is about 20 ms per input on WASM. |

**Spike results.**
- **Local harness** (`npm run dev`): both models load and run in the browser through the SRI-pinned
  import map. Load takes 0.3 s when cached, and inference about 20 ms per input. Scores match the
  Python reference.
- **Inside Gmail (HtmlService sandbox, overlay close and reload):** to verify on a real deployment.

## 15. Change: models run on every email (Cloud Run model service)

**Requirement change:** the classifiers must run automatically on every opened email, not as a
user-triggered "deep scan".

**Why this rules out the browser:** a card-based add-on has no client-side JavaScript (§2). The only
ways to run our code in the user's browser are a window the user opens (click per email) or a Chrome
extension (a separate product, desktop-only, and it still needs a server to get results into the
card). So automatic scoring means server-side inference.

**What we built:** `model-service/`, a ~120-line Node server using the same Transformers.js and the
same ONNX files, on Cloud Run.

| Aspect | Decision |
|---|---|
| Call path | The add-on adds one `POST /score` request to the same `UrlFetchApp.fetchAll` batch as the threat-intel lookups, so the models add no serial latency |
| Auth | Shared secret in the `X-Service-Key` header (constant-time compare). It lives in Secret Manager and in the gitignored `addon/Secrets.js`. Cloud Run's own IAM auth would need OIDC tokens from Apps Script, which means an extra OAuth scope and re-consent |
| Data minimization | Only the links (≤ 20) and the first 2,000 characters of subject and body. Bodies are never logged (only counts and latency). Results are cached per message in the *user's* cache |
| Input hardening | 64 KB body limit, http(s) URLs only, ≤ 2,048 characters each, JSON validation. 401 / 400 / 413 responses |
| Supply chain | `npm ci` with a lockfile. The image downloads the models and fails the build unless they match the committed `models.sha256` |
| Cost | `--min-instances 0 --max-instances 2`, 1 vCPU / 1 GiB. About 0.2 s per email, far inside Cloud Run's free tier |
| Failure mode | Service down, cold start too slow, or a bad response → model features are "not evaluated". The card says "ML models unavailable", and rules + intel still produce a score |

**Hosting attempts.** A Hugging Face Docker Space needs a paid plan now (HTTP 402), so we used Cloud
Run.

**Removed:** the deep-scan overlay page (`scan.html`), its web-app deployment, and the dev harness.

**Why the overlay was also fragile:** a web app that runs as the signed-in user fails for a
*secondary* Google account in a multi-login browser (`/macros/u/1/…` → "unable to open the file").
That would have broken the deep scan for many reviewers.

**Golden tests** now assert two verdicts per email: with models, and with the model service down.

## 16. Found in real Gmail testing

| Issue | Impact | Fix |
|---|---|---|
| bert-small's tokenizer config leaves `model_max_length` unset (~1e30), so the pipeline never truncated. Hebrew text: 2,000 chars → 982 tokens > 512 positions → ONNX error | Every long non-English email showed "ML models unavailable" | The service tokenizes with `max_length = model.config.max_position_embeddings` (512 text / 64 URL). Regression test with long Hebrew text |
| On that error, Transformers.js `console.error`ed the input tensors to Cloud Run logs | Token ids (reversible to email text) in logs, breaking the "no content in logs" rule | `console.error` filtered down to short strings. Old entries expire with the log retention |
| Display names arrive MIME-encoded (`=?UTF-8?B?…?=`) | Garbled "From" line, and "PayPal" hidden in base64 would bypass the display-name impersonation check | RFC 2047 decoding (B and Q, UTF-8 by hand since Apps Script has no TextDecoder) before any check, with tests |
| Image 645 MB compressed (onnxruntime ships a 272 MB CUDA provider plus Windows/macOS/ARM builds) | Over Artifact Registry's 0.5 GB free tier | Stripped in the Dockerfile → 324 MB. A cleanup policy keeps only the newest image |
