# Model benchmark

The samples and runner the two models were chosen with. The results, and what we chose and why,
are in [`../../MODELS.md`](../../MODELS.md).

* `samples.mjs`: 29 legitimate and 23 phishing emails (`subject\n\nbody`), and 37 legitimate and
  36 phishing URLs, shaped like what the add-on sends. Hand-written, so small and biased: a gate
  against regressions, not a measure of real-world accuracy.
* `bench.mjs`: runs every model in `MODELS` on the samples with the service's runtime (int8 ONNX in
  Transformers.js). It prints AUROC, false and true positives at 0.5 / 0.8 / 0.9, and every miss and
  false alarm.

```bash
cd model-service && node fetch-models.mjs && node benchmark/bench.mjs ../models <dir-with-candidates>
```

`BENCH_ONLY=<substring>` limits the run to matching models. `../test.mjs` uses the same samples to
gate the models in use.
