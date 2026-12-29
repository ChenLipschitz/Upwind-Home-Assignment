"""Prepare the two in-browser models in Transformers.js layout under ../models/.

1. urlbert-tiny-v4-phishing-classifier (URL classifier): published only as
   safetensors, so we export it to ONNX ourselves, quantize it to int8 and check
   it against PyTorch. We build it from the original weights rather than using a
   third-party ONNX copy.
   We do NOT use urlbert-tiny-v4-malicious-url-classifier: trained on the Kaggle
   "Malicious URLs" set, it learned that a scheme/"www." means phishing, so
   https://www.google.com scores 0.999 phishing. The acceptance check below
   guards against that kind of shortcut.
2. bert-small-phishing (email text classifier): already ONNX; we download
   the pinned int8 files.

Both are pinned to exact commits. The resulting folder can be served from any
static host (GitHub Pages, HF repo); see README "Model hosting".

Usage:  python -I scripts/prepare_models.py
Needs:  torch, transformers, onnx, onnxruntime, onnxscript
"""

import json
import shutil
import sys
import urllib.request
from pathlib import Path

import numpy as np
import onnxruntime as ort
import torch
from onnxruntime.quantization import QuantType, quantize_dynamic
from transformers import AutoModelForSequenceClassification, AutoTokenizer

MODELS_DIR = Path(__file__).resolve().parent.parent / "models"

URL_MODEL = "CrabInHoney/urlbert-tiny-v4-phishing-classifier"
URL_MODEL_REV = "fd962a5cd04e20ceed46aa8a6e31a2b40d4c8916"
# The model card names the classes ("good"/"fish"); config.json only has LABEL_0/1.
URL_LABELS = {0: "benign", 1: "phishing"}

TEXT_MODEL = "onnx-community/bert-small-phishing-ONNX"
TEXT_MODEL_REV = "cfe22cf93103a4ed9c6cf18fc4d2d0b6aa734dc0"
TEXT_MODEL_FILES = [
    "config.json",
    "tokenizer.json",
    "tokenizer_config.json",
    "special_tokens_map.json",
    "vocab.txt",
    "onnx/model_quantized.onnx",
]

# Acceptance set: real-world shaped URLs (always with a scheme, as in emails).
BENIGN_URLS = [
    "https://www.google.com/search?q=weather",
    "https://github.com/login",
    "https://en.wikipedia.org/wiki/Phishing",
    "https://www.amazon.com/gp/your-account/order-history",
    "https://www.paypal.com/myaccount/summary",
]
PHISHING_URLS = [
    "http://paypa1-secure-login.xyz/verify/account.php",
    "http://192.168.10.5/office365/login.html",
    "https://secure-paypal.com.verify-account.info/login",
    "https://drive-google.com/file/d/xyz/view",
    "https://dhl-parcel-redelivery.icu/track?id=88",
]
SAMPLE_URLS = BENIGN_URLS + PHISHING_URLS


def export_url_model() -> None:
    out = MODELS_DIR / URL_MODEL
    (out / "onnx").mkdir(parents=True, exist_ok=True)

    tok = AutoTokenizer.from_pretrained(URL_MODEL, revision=URL_MODEL_REV)
    model = AutoModelForSequenceClassification.from_pretrained(URL_MODEL, revision=URL_MODEL_REV)
    model.eval()
    model.config.id2label = URL_LABELS
    model.config.label2id = {v: k for k, v in URL_LABELS.items()}
    model.config.save_pretrained(out)
    tok.save_pretrained(out)

    enc = tok(SAMPLE_URLS[:2], padding=True, truncation=True, return_tensors="pt")
    inputs = (enc["input_ids"], enc["attention_mask"], enc["token_type_ids"])
    fp32_path = out / "onnx" / "model.onnx"
    batch, seq = torch.export.Dim("batch"), torch.export.Dim("sequence")
    torch.onnx.export(
        model,
        inputs,
        str(fp32_path),
        input_names=["input_ids", "attention_mask", "token_type_ids"],
        output_names=["logits"],
        dynamic_shapes=({0: batch, 1: seq}, {0: batch, 1: seq}, {0: batch, 1: seq}),
        dynamo=True,
        external_data=False,
    )
    quant_path = out / "onnx" / "model_quantized.onnx"
    quantize_dynamic(str(fp32_path), str(quant_path), weight_type=QuantType.QInt8)
    fp32_path.unlink()  # ship only the int8 model

    verify_url_model(model, tok, quant_path)


def verify_url_model(model, tok, onnx_path: Path) -> None:
    enc = tok(SAMPLE_URLS, padding=True, truncation=True, return_tensors="pt")
    with torch.no_grad():
        ref = torch.softmax(model(**enc).logits, dim=-1).numpy()
    sess = ort.InferenceSession(str(onnx_path))
    logits = sess.run(None, {k: v.numpy() for k, v in enc.items()})[0]
    got = np.exp(logits) / np.exp(logits).sum(axis=-1, keepdims=True)
    print(f"urlbert int8 vs fp32 max |dp| = {np.abs(ref - got).max():.4f}")
    for url, p in zip(SAMPLE_URLS, got):
        print(f"  {URL_LABELS[int(p.argmax())]:<10} {p.round(3)}  {url}")
    if (ref.argmax(-1) != got.argmax(-1)).any():
        sys.exit("int8 model disagrees with PyTorch on a sample URL")
    expected = np.array([0] * len(BENIGN_URLS) + [1] * len(PHISHING_URLS))
    if (got.argmax(-1) != expected).any():
        sys.exit("URL model failed the acceptance set (dataset shortcut?)")


def download_text_model() -> None:
    out = MODELS_DIR / TEXT_MODEL
    for name in TEXT_MODEL_FILES:
        dest = out / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        url = f"https://huggingface.co/{TEXT_MODEL}/resolve/{TEXT_MODEL_REV}/{name}"
        with urllib.request.urlopen(url) as resp, open(dest, "wb") as f:
            shutil.copyfileobj(resp, f)
    cfg = json.loads((out / "config.json").read_text())
    print(f"bert-small-phishing labels: {cfg['id2label']}")
    verify_text_model(out)


SAMPLE_EMAILS = {
    "benign: github password reset": "Reset your GitHub password. We heard that you lost your GitHub password. "
    "Sorry about that! But don't worry, you can use the following link to reset your password. "
    "If you don't use this link within 3 hours, it will expire.",
    "benign: team lunch": "Hi all, lunch on Thursday is moved to 1pm because of the product review. "
    "Same place as last time. Let me know if you have dietary restrictions.",
    "benign: newsletter": "This week in cloud security: three talks from our conference, a new guide to "
    "Kubernetes runtime protection and our product changelog. Unsubscribe or manage preferences.",
    "phishing: account suspended": "Dear Customer, your account has been suspended due to unusual activity. "
    "Verify your identity within 24 hours by clicking the link below and confirming your password, "
    "or your account will be permanently closed.",
    "phishing: BEC bank details": "Hi, I need you to process an urgent wire transfer today. Our bank details "
    "have changed, please use the new account below and keep this confidential until the audit is done.",
}


def verify_text_model(model_dir: Path) -> None:
    tok = AutoTokenizer.from_pretrained(model_dir)
    sess = ort.InferenceSession(str(model_dir / "onnx" / "model_quantized.onnx"))
    names = {i.name for i in sess.get_inputs()}
    for label, text in SAMPLE_EMAILS.items():
        enc = tok(text, truncation=True, max_length=512, return_tensors="np")
        logits = sess.run(None, {k: v for k, v in enc.items() if k in names})[0][0]
        p = np.exp(logits) / np.exp(logits).sum()
        print(f"  P(phishing)={p[1]:.3f}  {label}")


if __name__ == "__main__":
    export_url_model()
    download_text_model()
    for p in sorted(MODELS_DIR.rglob("*.onnx")):
        print(f"{p.relative_to(MODELS_DIR)}: {p.stat().st_size / 1e6:.1f} MB")
