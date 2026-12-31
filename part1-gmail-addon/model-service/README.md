---
title: Email Scorer Models
emoji: 🛡️
colorFrom: blue
colorTo: red
sdk: docker
app_port: 7860
pinned: false
license: apache-2.0
---

# Model service for the Gmail "Malicious Email Scorer" add-on

Runs two ONNX phishing classifiers with Transformers.js (onnxruntime-node):

| Model | Input | Output |
|---|---|---|
| `Project-Bastion/url-phishing-classifier` (int8, 86 MB) | each link URL: origin + path, tokens collapsed, no query (`url-input.mjs`) | P(phishing) |
| `onnx-community/bert-small-phishing-ONNX` (int8, 29 MB) | subject + body (≤ 4,000 chars) | P(phishing) |

Both were chosen on the benchmark in [`benchmark/`](benchmark/README.md) (results: [`../MODELS.md`](../MODELS.md)). `fetch-models.mjs` downloads them from
Hugging Face at pinned commits and checks every file against `models.sha256`. The Docker build runs
it, and so should you before the tests.

```
POST /score   Authorization: Bearer <Google ID token>   {"urls": ["https://…"], "text": "…"}
→ {"urls": [0.01, 0.99], "text": 0.87, "ms": 180}
GET /health → {"ok": true}
```

* **Auth, per user:** the add-on sends the user's Google ID token (`ScriptApp.getIdentityToken()`).
  The service checks Google's signature (keys from Google's JWKS, cached), the issuer, the expiry,
  and that `aud` is in `ID_TOKEN_AUDIENCES`, which is the Apps Script project's OAuth client ID.
  `ALLOWED_EMAILS` (`a@x.com,@company.com`) optionally narrows access to some users.
* `SERVICE_KEY` / `X-Service-Key`, the older shared key, still works while it's set. It's there for
  the switch-over only. The service refuses to start with neither configured.
* Request bodies are validated (≤ 20 http(s) URLs, 64 KB) and never logged.

```bash
npm install && node fetch-models.mjs && npm test
```

Source: https://github.com/ChenLipschitz/upwind-home-assignment (`part1-gmail-addon/model-service`).
