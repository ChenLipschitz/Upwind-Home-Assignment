# Part 1 — Gmail Add-on: Malicious Email Scorer

A Gmail add-on that scores the opened email from 0 to 100, gives a verdict (Safe / Suspicious /
Malicious), and explains it with the signals that contributed most. It combines three layers:
**rules** written in code, **threat intelligence** lookups, and **two small open-source ML models**
(ONNX, run on every email by a small model service).

| Document | What's in it |
|---|---|
| [`../START_HERE.md`](../START_HERE.md) | How to run and start everything, both parts |
| [`DEPLOYMENT.md`](DEPLOYMENT.md) | Tests, running the model service locally, deploying your own copy, troubleshooting, cost |
| [`MODELS.md`](MODELS.md) | The models we use, how we chose them, and the benchmark |
| [`../docs/DESIGN.md`](../docs/DESIGN.md) | Design rationale, research and trade-offs |

## How to run

The add-on is installed as a Gmail test deployment on chenlipy@gmail.com:

1. Open Gmail as chenlipy@gmail.com (with several accounts in one browser:
   `https://mail.google.com/mail/?authuser=chenlipy@gmail.com`).
2. Click the shield icon **Malicious Email Scorer** in the side panel. It's on the right, or on
   the left when Gmail is in a right-to-left language.
3. Open any email. The card shows the score, verdict and reasons within 2–3 s. The first email
   after an idle period can take about 10 s while Cloud Run starts.

### Use it from another Google account (e.g. a reviewer)

The add-on is a Gmail **test deployment**, and Google lets only people who can edit the Apps Script
project install one. It runs on our Cloud Run models, so there is nothing to deploy. About 5 minutes:

1. **The owner shares the project.** As chenlipy@gmail.com, open the
   [Apps Script project](https://script.google.com/d/1Qf7lrZstDDzHbq8CZwrQuhW4dFSJtaVbku8lCDRH_IFQNC-B-GUyu61M/edit),
   click **Share** (the person icon at the top), add the other account as **Editor**, and click
   **Share**.
2. **Open the project as the new account.** Use the same link, and check the account picture at
   the top. If the browser uses a different account, switch with the account switcher, or use a
   Chrome profile signed in to the new account.
3. **Install:** click **Deploy → Test deployments**, then **Install** next to
   "Google Workspace Add-on", then **Done**.
4. **Authorize, once:**
   1. Open the file **`Main.gs`** in the file list. The function menu stays empty ("No functions")
      while another file is open.
   2. Choose **`onHomepage`** in the function menu, and click **Run**.
   3. Click **Review permissions** and pick the new account.
   4. Google shows **"Google hasn't verified this app"**. This is expected for an add-on that isn't
      published. Click **Advanced → Go to Malicious Email Scorer (unsafe) → Allow**.
5. **Use it:** open Gmail as the new account
   (`https://mail.google.com/mail/?authuser=NEW_ACCOUNT@gmail.com`). Click the shield icon
   **Malicious Email Scorer** in the side panel, and open any email.

In a Hebrew (right-to-left) interface, the buttons sit on the opposite side, and they're called
**פריסה → פריסות לבדיקה → התקנה** (Deploy → Test deployments → Install). Authorization is
**הפעלה → בדיקת ההרשאות → מתקדם → מעבר אל Malicious Email Scorer → התרה** (Run → Review permissions
→ Advanced → Go to → Allow).

**Before sharing:** an editor can see every file in the project, including `Secrets.js` with the
Safe Browsing and URLhaus keys and the model service's shared key. Share only with people you
trust, remove them from the project afterwards (**Share** → their role → **Remove access**), and
rotate those keys.

To deploy your own copy instead (your own Cloud Run service and Apps Script project), see
[`DEPLOYMENT.md`](DEPLOYMENT.md).

## Screenshots

Taken in Gmail (right-to-left layout, so the add-on panel is on the left).

| Phishing test email: **Malicious 98/100** | Real Google email: **Safe 17/100** |
|---|---|
| ![Fake "Your password expires today" email scored Malicious 98/100](docs/screenshots/malicious-password-phish.png) | ![Google "finish setting up" email scored Safe 17/100](docs/screenshots/safe-google-setup.png) |
| Link text shows `accounts.google.com` but goes to `accounts-google.verify-session.top`. Reasons: URL model 100%, text model 98%, link-text mismatch, "google" in an unrelated subdomain, pressure wording. | The wording reads 96% phishing-like, but DMARC proves it's from google.com, and Google's own `c.gle` link isn't scored. This email scored 60 / Malicious before the model change ([MODELS.md](MODELS.md)). |

| Marketing that reads like phishing: **Safe 15/100** | All signals for the phishing email |
|---|---|
| ![Educative "$35 credit, log in to apply" email scored Safe 15/100](docs/screenshots/safe-marketing.png) | <img src="docs/screenshots/all-signals.png" alt="All signals card: each signal's value times its weight" width="260"> |
| "Log in & apply credit" with a deadline scores 86% on the text model. But the sender is DMARC-verified and no other signal agrees, and a model can't flag an email alone. | Each signal as value × weight. ⚠️ adds risk, ✅ reassures, and anything not checked is listed as "not evaluated", never as passed. |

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

* Everything runs automatically when an email is opened. The models run in parallel with the
  threat-intel lookups.
* **Why a model service and not the browser:** a card-based add-on has no client-side JavaScript.
  Google renders the cards, so the add-on can't run a model in the user's browser. The only
  in-browser options are a popup the user clicks (built first, see DESIGN.md §14) or a separate
  Chrome extension. Running on every email without a click means the models must run server-side.
* If the model service is unreachable, the model features show as "not evaluated", and the score
  comes from rules and intel alone. The card subtitle says so.

### Scoring

`score = round(100 · σ(−3 + Σ wᵢ·fᵢ))`. Each feature fᵢ ∈ [0, 1] has a weight in
[`addon/Scoring.js`](addon/Scoring.js):

| Tier | Weight | Features | Meaning |
|---|---|---|---|
| Near-conclusive | 2.5–3.0 | look-alike sender domain, dangerous attachment, threat-intel hit | enough on its own to reach Suspicious |
| Strong / uncalibrated | 2.0 | DMARC fail, **URL model**, **text model** | needs another signal to agree before it flags anything |
| Contextual | 0.5–1.5 | SPF/DKIM, Reply-To / Return-Path mismatch, display-name impersonation, link-text mismatch, URL structure, new domain, pressure language, forms, first-time sender | common in legitimate mail, so only meaningful in combination |
| Reassuring | −1.0 | DMARC pass for an organizational (non-freemail) domain | the sender is who it claims to be |

**Overrides:**
* Your blocklist → 100.
* Your trusted list → at most 20, but only when DMARC passes. A forged `From:` on a trusted domain
  gets no discount.
* A Safe Browsing or URLhaus hit → at least 90. Applied last, so no list entry can hide a
  known-malicious link.

## APIs used

| API | Why |
|---|---|
| Apps Script `CardService`, `GmailApp` (current-message scope) | UI and reading the opened message |
| `PropertiesService` (user), `CacheService` (user/script) | settings, history, intel and model-result caches |
| `UrlFetchApp.fetchAll` | intel lookups and the model service, in one parallel batch |
| `ScriptApp.getIdentityToken` | the user's Google ID token, sent to the model service |
| Google Safe Browsing v4 `threatMatches:find` | known phishing/malware URLs (needs an API key) |
| URLhaus `/v1/url/` (abuse.ch) | known malware-distribution URLs (needs a free Auth-Key) |
| RDAP (registry servers from the IANA bootstrap) | domain registration date |
| Model service `POST /score` (our Cloud Run service) | URL and text classifier probabilities |
| Hugging Face (build time only) | model weights at pinned commits, SHA-256 checked |
| Transformers.js 4.3.2 + onnxruntime-node | running the ONNX models inside the service |

## Implemented features

* **Headers:** SPF / DKIM / DMARC from Gmail's own `Authentication-Results` header. We only read the
  `mx.google.com` header, because senders can add fake ones. Reply-To and Return-Path mismatch.
* **Sender identity:**
  * Brand look-alikes: homoglyphs like `paypa1` and `rnicrosoft`, edit distance, brand + extra
    words, brand in a subdomain, punycode.
  * Brand words count only as whole hyphen-separated tokens, so `purchase.com` isn't "chase".
  * Display-name impersonation, and first-time sender.
* **Links:**
  * Redirect wrappers are unwrapped first, and every check below runs on the real destination:
    `google.com/url?q=`, Outlook Safe Links, Proofpoint `urldefense`, `l.facebook.com`,
    `youtube.com/redirect`.
  * Visible text vs. real destination, raw IPs, `@` tricks, shorteners, high-abuse TLDs,
    free-hosting subdomains, deep subdomains, plain http.
* **Content and attachments:** pressure / credential / payment language, embedded forms and password
  fields, executables, double extensions (`invoice.pdf.exe`), disk images, HTML/SVG attachments,
  macro-enabled Office files.
* **Threat intel:** Google Safe Browsing v4, URLhaus, and domain age via RDAP (registry servers
  called directly), all fetched in parallel and cached for 6 h. If the batch fails, the models and
  Safe Browsing are retried on their own while time allows.
* **ML on every email:** a URL classifier on each link and a text classifier on the subject and
  body. The URL model sees only the origin and path, and skips links that hide their destination
  or belong to a verified brand sender. Details and the benchmark they were chosen on:
  [`MODELS.md`](MODELS.md).
* **User controls:** block or trust a sender or domain, sensitivity (low / normal / high), history of
  the last 20 scans with no content stored, and "N earlier non-safe emails from this domain".
* **Explanation:** top reasons with concrete evidence, reassuring signals, and an "All signals" card
  with value × weight for every feature.
* **Security and privacy:**
  * **Least privilege:** the add-on reads only the open message
    (`gmail.addons.current.message.readonly`), never the mailbox.
  * **No link visits:** we never visit links from the email. URLs go only to reputation APIs, and
    `urlFetchWhitelist` restricts outbound hosts.
  * **Minimal data sent out:** the model service gets the links and the first 2,000 characters.
    It accepts only the user's own Google ID token for this add-on, so each user can be revoked
    and the add-on holds no shared secret. It never logs bodies.
  * **No injection:** every email-derived string is escaped in the card. MIME-encoded names are
    decoded before any check.
  * **Secrets and supply chain:** no secrets in git, and the Safe Browsing key goes in a header.
    Dependencies are pinned, and model weights are pinned and checksum-verified.

## Known limitations

* **Email content leaves Google.** The models run in our Cloud Run service, so each email's links
  and its first 2,000 characters are sent there. A card add-on can't run code in the browser. The
  only in-browser alternatives are a click-per-email popup or a separate Chrome extension.
* **The text model raises false alarms.** It flags about a quarter of legitimate transactional mail.
  It's trained on public, mostly English data, and LLM-written phishing can evade it. No candidate
  did better ([`MODELS.md`](MODELS.md)), so it can't flag an email without a second signal.
* **Attachments are judged by name and type only.** Nothing is opened, hashed or sandboxed, so
  malware in an innocently named file isn't detected.
