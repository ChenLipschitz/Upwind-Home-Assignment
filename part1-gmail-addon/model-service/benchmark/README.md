# Model benchmark

`samples.mjs` holds what the add-on really sends to the models: `subject\n\nbody` texts and link
URLs (after redirect unwrapping). The legitimate side is mostly **transactional mail**: sign-in
alerts, receipts, resets, invites, and links with opaque tracking tokens, plus a few Hebrew emails.
Public phishing corpora mostly lack these, and they're where our first models failed. Google's
"finish setting up your Linux" email scored 60 / Malicious: its `c.gle` link got 0.996 from the URL
model and its wording 0.96 from the text model. The phishing side copies current lures, including
BEC with no links, and URL tricks, including phishing hosted on hacked sites and cloud storage.

The samples are hand-written: 29 legitimate and 23 phishing emails, 37 legitimate and 36 phishing
URLs. That's a small, biased set: it gates regressions and compares candidates on our kind of
mail, but it doesn't measure real-world accuracy.

```bash
node fetch-models.mjs                     # the models in use, into ../models
node benchmark/bench.mjs ../models <dir-with-candidates>
```

## Results (2026-12-31, int8 ONNX in transformers.js, same runtime as the service)

AUROC is how well the scores rank phishing above legitimate. FP is the share of legitimate items
flagged and TP the share of phishing caught, at the threshold shown.

### URL models

| Model, input | AUROC | @0.5 FP / TP | @0.8 FP / TP | ms/URL | Size |
|---|---|---|---|---|---|
| CrabInHoney/urlbert-tiny-v4-phishing-classifier, full URL (before) | 0.897 | 35% / 97% | 30% / 92% | 6 | 4.7 MB |
| urlbert-tiny, `urlForModel` input | 0.950 | 30% / 97% | 19% / 92% | 8 | 4.7 MB |
| Project-Bastion/url-phishing-classifier, full URL | 0.923 | 32% / 97% | 27% / 97% | 28 | 86 MB |
| Project-Bastion, origin only | 0.951 | 11% / 86% | 8% / 86% | 25 | 86 MB |
| **Project-Bastion, `urlForModel` input (chosen)** | **0.981** | 22% / **100%** | 22% / **100%** | 27 | 86 MB |

* Both URL models react to opaque tokens, not phishing. Every tracking link scored ~1.0, even on
  `google.com`. So the service now scores `urlForModel(url)`: the origin and path, with tokens
  collapsed and no query or fragment (`url-input.mjs`).
* Origin-only input has the fewest false alarms, but it misses phishing on hacked sites and cloud
  storage, where only the path gives it away. `urlForModel` keeps the path and catches every one.
* The remaining false alarms are links the add-on already doesn't send to this model:
  * mail tracking redirects (SendGrid, Mailchimp) and shorteners;
  * a verified brand sender's own domains (`c.gle` in Google's mail, `docusign.com` in DocuSign's).

  The rest are a clinic's appointment page and a Google Cloud Storage file.

### Text models

| Model | AUROC | @0.5 FP / TP | @0.8 FP / TP | ms/email | Size |
|---|---|---|---|---|---|
| **onnx-community/bert-small-phishing-ONNX (kept)** | 0.813 | 28% / 87% | 24% / 65% | 6 | 29 MB |
| Project-Bastion/phishing-email-classifier | 0.829 | 24% / 74% | 24% / 70% | 49 | 86 MB |
| cybersectony/phishing-email-detection-distilbert_v2.4.1 (onnx-community export) | 0.763 | 52% / 83% | 48% / 83% | 14 | 68 MB |
| min(bert-small, Bastion): both must agree | 0.903 | 7% / 65% | 7% / 39% | 55 | 115 MB |

* No text model handles legitimate transactional mail well. Each flags a different quarter of it:
  sign-in alerts, receipts, resets.
* Bastion flags all Hebrew mail (it is English-only). It also misses the BEC, gift-card, payroll and
  invoice-change scams: emails with no links, where the text model is the only signal.
* Requiring both models to agree cuts false alarms to 7%, but it misses the same link-less scams.
  So we kept bert-small. By design no model output can flag an email alone (weight 2.0,
  `Scoring.js`), so its false alarms only count when another signal agrees.

The Project-Bastion models are new (November 2026) and have few downloads. Their published
numbers count for nothing here, which is why the choice rests on this benchmark. The files are
ONNX (data, no code), Apache-2.0, pinned to a commit and checked against `models.sha256`.
