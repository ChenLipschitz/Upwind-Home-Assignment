# Upwind Security — Home Assignment

| Part | Status | Where |
|---|---|---|
| **1. Gmail Add-on: Malicious Email Scorer** | Implemented, deployed, tested in Gmail | [`part1-gmail-addon/`](part1-gmail-addon/README.md) · design: [`docs/DESIGN.md`](docs/DESIGN.md) |
| **2. Secure Development: Backend** | Not started | — |

## Part 1 in one minute

A Gmail add-on that scores every opened email from 0 to 100, gives a verdict (Safe / Suspicious /
Malicious), and explains it with the strongest signals. Three layers feed one weighted feature
vector:

* **Rules** (code): SPF/DKIM/DMARC from Gmail's own header, look-alike domains (`paypa1.com`),
  display-name impersonation, link text vs. real destination, risky attachments, pressure language.
* **Threat intel:** Google Safe Browsing, URLhaus, and domain age via RDAP.
* **Two small open-source models** on every email, served by our own Cloud Run service:
  `urlbert-tiny-v4-phishing-classifier` on each link and `bert-small-phishing` on the wording.

The score is `100 · σ(−3 + Σ wᵢ·fᵢ)`, with overrides for the user's block/trust lists and threat-intel
hits. Models get weight 2.0, so neither can flag an email on its own. They're uncalibrated: the text
model rates a genuine GitHub password reset as 92% phishing.

```
Gmail ─▶ Apps Script add-on ─┬─▶ rules (local)
                             ├─▶ Safe Browsing / URLhaus / RDAP   ┐ one parallel
                             └─▶ model service (Cloud Run, ONNX)  ┘ UrlFetchApp batch
                             ─▶ weighted score ─▶ card: verdict, reasons, block/trust, history
```

**Findings along the way** (details in [`docs/DESIGN.md`](docs/DESIGN.md) §14–§15):
* The commonly suggested `urlbert-tiny-v4-malicious-url-classifier` learned a dataset shortcut:
  `https://www.google.com` scores 99.9% phishing. We switched models and added an acceptance test.
* Card add-ons can't run JavaScript in the browser. A click-to-scan popup can run the models in the
  browser but needs a click per email, so the models moved to a service to run on *every* email.
* Two bugs found only in real Gmail testing, both fixed and covered by regression tests:
  * Non-English emails overflowed the text model's 512-token limit.
  * MIME-encoded sender names (`=?UTF-8?B?…?=`) bypassed the display-name check.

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
```

## Quick start

```bash
cd part1-gmail-addon && npm test
```
```bash
cd part1-gmail-addon/model-service && npm install && npm test
```

Full deployment steps (Cloud Run + Apps Script) are in the
[Part 1 run guide](part1-gmail-addon/README.md#run-guide).
