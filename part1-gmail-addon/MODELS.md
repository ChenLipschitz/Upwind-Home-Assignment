# Models and benchmark

The add-on runs two small open-source classifiers on every email, in the model service
([`model-service/`](model-service/README.md), Cloud Run). This file covers which models we use, how
we chose them, and the benchmark we chose them with.

## Models in use

| Model | Input | Size | Per item |
|---|---|---|---|
| [`Project-Bastion/url-phishing-classifier`](https://huggingface.co/Project-Bastion/url-phishing-classifier) (DistilRoBERTa, int8 ONNX) | each link: origin + path, opaque tokens collapsed, no query ([`url-input.mjs`](model-service/url-input.mjs)) | 86 MB | ~27 ms |
| [`onnx-community/bert-small-phishing-ONNX`](https://huggingface.co/onnx-community/bert-small-phishing-ONNX) (int8 ONNX) | subject + body, first 2,000 characters | 29 MB | ~6 ms |

* **Pinned.** Both are downloaded from Hugging Face at a fixed commit by
  [`fetch-models.mjs`](model-service/fetch-models.mjs), and every file must match
  [`models.sha256`](model-service/models.sha256). The weights are not in git.
* **The add-on skips some links for the URL model:**
  * Links whose string hides the destination: known mail-tracking redirects and shorteners.
  * Links on a DMARC-verified brand sender's own domains, such as Google's `c.gle` in mail from
    google.com.
  * Redirect wrappers (`google.com/url?q=`, Safe Links, `urldefense`, …) are unwrapped first, so
    the model scores the real destination.
* **Weight 2.0.** No model output can flag an email on its own (see
  [Scoring](README.md#scoring)). A model's false alarms only matter when another signal agrees.

## How we choose a model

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
   if they regress: a missed phishing URL, or URL AUROC below 0.97.

## The benchmark

[`model-service/benchmark/samples.mjs`](model-service/benchmark/samples.mjs) holds 29 legitimate
and 23 phishing emails, and 37 legitimate and 36 phishing URLs. They're hand-written to match what
the add-on sends: subject + body, and link URLs after redirect unwrapping.

* **Legitimate side:** mostly transactional mail, such as sign-in alerts, receipts, resets, invites
  and tracking links with opaque tokens, plus Hebrew emails. Public phishing corpora mostly lack
  these, and they are where our first models failed. Google's "finish setting up your Linux" email
  scored 60 / Malicious: its `c.gle` link got 0.996 and its wording 0.96.
* **Phishing side:** current lures, including link-less BEC, gift-card and payroll scams, and URL
  tricks, including phishing on hacked sites and cloud storage.

It is small and biased: good for comparing candidates on our kind of mail and catching regressions,
not a measure of real-world accuracy. Run it (the runner prints every miss and false alarm):

```bash
cd model-service && node fetch-models.mjs && node benchmark/bench.mjs ../models <dir-with-candidates>
```

## Results (2026-12-31)

All runs use int8 ONNX in Transformers.js, the same runtime as the service. AUROC is how well the
scores rank phishing above legitimate. FP is the share of legitimate items flagged and TP the share
of phishing caught, at threshold 0.5 and 0.8.

### URL models

| Model, input | AUROC | @0.5 FP / TP | @0.8 FP / TP | ms/URL | Size |
|---|---|---|---|---|---|
| CrabInHoney/urlbert-tiny-v4-phishing-classifier, full URL (before) | 0.897 | 35% / 97% | 30% / 92% | 6 | 4.7 MB |
| urlbert-tiny, tokens stripped | 0.950 | 30% / 97% | 19% / 92% | 8 | 4.7 MB |
| Project-Bastion/url-phishing-classifier, full URL | 0.923 | 32% / 97% | 27% / 97% | 28 | 86 MB |
| Project-Bastion, origin only | 0.951 | 11% / 86% | 8% / 86% | 25 | 86 MB |
| **Project-Bastion, tokens stripped (in use)** | **0.981** | 22% / **100%** | 22% / **100%** | 27 | 86 MB |

### Text models

| Model | AUROC | @0.5 FP / TP | @0.8 FP / TP | ms/email | Size |
|---|---|---|---|---|---|
| **onnx-community/bert-small-phishing-ONNX (in use)** | 0.813 | 28% / 87% | 24% / 65% | 6 | 29 MB |
| Project-Bastion/phishing-email-classifier | 0.829 | 24% / 74% | 24% / 70% | 49 | 86 MB |
| cybersectony/phishing-email-detection-distilbert_v2.4.1 (onnx-community export) | 0.763 | 52% / 83% | 48% / 83% | 14 | 68 MB |
| min(bert-small, Bastion): both must agree | 0.903 | 7% / 65% | 7% / 39% | 55 | 115 MB |

## What we chose, and why

* **URLs: Project-Bastion's classifier, fed the URL with its tokens stripped.**
  * Both URL models reacted to opaque tokens (ids, tracking blobs), not to phishing: every tracking
    link scored ~1.0, even on `google.com`. So the service scores the origin and the path, with
    tokens collapsed and no query ([`url-input.mjs`](model-service/url-input.mjs)).
  * Origin-only input has the fewest false alarms, but it misses phishing on hacked sites and cloud
    storage, where only the path gives it away.
  * Its remaining false alarms are mostly links the add-on doesn't send to the model: mail tracking
    redirects, shorteners, and a DMARC-verified brand sender's own domains (`c.gle` in Google's
    mail). The rest are a clinic's appointment page and a Google Cloud Storage file.
* **Text: we kept bert-small.**
  * No candidate handled legitimate transactional mail well: each flags a different quarter of it
    (sign-in alerts, receipts, resets).
  * Bastion's email model flags all Hebrew mail (it is English-only) and misses the link-less BEC,
    gift-card, payroll and invoice-change scams, where the text model is the only signal.
  * Requiring both models to agree cuts false alarms to 7%, but it misses those same scams.
* **Trust.** The Project-Bastion models are new (November 2026, few downloads), so their published
  numbers count for nothing here. The choice rests on this benchmark. The files are ONNX (data, no
  code), Apache-2.0, pinned to a commit and checked against `model-service/models.sha256`.

## Changing a model

Download the candidate into a separate folder in Transformers.js layout
(`<org>/<name>/onnx/model_quantized.onnx`), then compare it on the benchmark:

```bash
cd model-service && node benchmark/bench.mjs ../models <dir-with-candidates>
```

To switch, add it to `MODELS` in `benchmark/bench.mjs` if it's new, change the commit in
`fetch-models.mjs` and the hashes in `models.sha256`, and update `MODELS` in `server.mjs`. Then run
the model-service tests.
