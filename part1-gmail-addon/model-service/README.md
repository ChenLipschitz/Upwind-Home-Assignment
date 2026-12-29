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

Runs two small ONNX phishing classifiers with Transformers.js (onnxruntime-node):

| Model | Input | Output |
|---|---|---|
| `CrabInHoney/urlbert-tiny-v4-phishing-classifier` (int8 ONNX export, 4.7 MB) | each link URL | P(phishing) |
| `onnx-community/bert-small-phishing-ONNX` (int8, 29 MB) | subject + body (≤ 4,000 chars) | P(phishing) |

```
POST /score   X-Service-Key: <secret>   {"urls": ["https://…"], "text": "…"}
→ {"urls": [0.01, 0.99], "text": 0.87, "ms": 180}
GET /health → {"ok": true}
```

* Requires the `SERVICE_KEY` secret (Space settings → secrets). Requests without the matching
  `X-Service-Key` header get 401, and the service refuses to start without it.
* Request bodies are validated (≤ 20 http(s) URLs, 64 KB) and never logged.
* Model files are downloaded at build time and checked against `models.sha256`.

Source: https://github.com/ChenLipschitz/upwind-home-assignment (`part1-gmail-addon/model-service`).
