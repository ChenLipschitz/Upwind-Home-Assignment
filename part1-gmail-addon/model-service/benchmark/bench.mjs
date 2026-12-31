// Compares phishing models on benchmark/samples.mjs with the runtime the service uses
// (transformers.js + onnxruntime-node, int8 ONNX).
//
//   node benchmark/bench.mjs <models-dir> [<models-dir> ...]      BENCH_ONLY=<substring> to filter
//
// Each <models-dir> holds models in Transformers.js layout (<org>/<name>/onnx/model_quantized.onnx).
import { existsSync } from 'node:fs';
import { env, AutoTokenizer, AutoModelForSequenceClassification } from '@huggingface/transformers';
import { LEGIT_EMAILS, PHISHING_EMAILS, LEGIT_URLS, PHISHING_URLS } from './samples.mjs';
import { urlForModel } from '../url-input.mjs';

env.allowRemoteModels = false;

const softmax = (xs) => {
  const m = Math.max(...xs);
  const ex = xs.map((x) => Math.exp(x - m));
  const s = ex.reduce((a, b) => a + b, 0);
  return ex.map((x) => x / s);
};
const byLabel = (label) => (logits, config) => softmax(logits)[Number(Object.entries(config.id2label).find(([, l]) => l === label)[0])];

// maxLength: tokens kept (the model card's recommendation, else the model's limit).
const MODELS = {
  'onnx-community/bert-small-phishing-ONNX': { kind: 'text', maxLength: 512, phishing: byLabel('phishing') },
  'Project-Bastion/phishing-email-classifier': { kind: 'text', maxLength: 256, phishing: byLabel('phishing') },
  // 4 classes: legitimate_email, phishing_email, legitimate_url, phishing_url. Email = classes 0 vs 1.
  'onnx-community/phishing-email-detection-distilbert_v2.4.1-ONNX': { kind: 'text', maxLength: 512, phishing: (l) => softmax(l.slice(0, 2))[1] },
  'CrabInHoney/urlbert-tiny-v4-phishing-classifier': { kind: 'url', maxLength: 64, phishing: byLabel('phishing') },
  'Project-Bastion/url-phishing-classifier': { kind: 'url', maxLength: 128, phishing: byLabel('phishing') },
};

// What each model is scored on. URL variants: the full URL, the origin only, and urlForModel
// (what the service sends: origin + path, opaque tokens collapsed, no query or fragment).
const origin = (u) => (u.match(/^[a-z]+:\/\/[^/?#]+/i) || [u])[0] + '/';
const URL_INPUTS = { full: (u) => u, origin, service: urlForModel };
const latin = (t) => (t.match(/[A-Za-z]/g) || []).length >= 0.5 * (t.match(/\p{L}/gu) || []).length;

const LEGIT_TEXT = Object.entries(LEGIT_EMAILS);
const PHISH_TEXT = Object.entries(PHISHING_EMAILS);

async function scores(dir, name, spec, prep) {
  env.localModelPath = dir;
  const tokenizer = await AutoTokenizer.from_pretrained(name);
  const model = await AutoModelForSequenceClassification.from_pretrained(name, { dtype: 'q8' });
  const run = async (input) => {
    const inputs = await tokenizer(prep(input), { truncation: true, max_length: spec.maxLength });
    return spec.phishing(Array.from((await model(inputs)).logits.data, Number), model.config);
  };
  const [legit, phish] = spec.kind === 'text' ? [LEGIT_TEXT, PHISH_TEXT] : [LEGIT_URLS.map((u) => [u, u]), PHISHING_URLS.map((u) => [u, u])];
  const t0 = performance.now();
  const neg = [];
  const pos = [];
  for (const [label, input] of legit) neg.push([label, await run(input)]);
  for (const [label, input] of phish) pos.push([label, await run(input)]);
  return { neg, pos, ms: (performance.now() - t0) / (neg.length + pos.length) };
}

function auroc(neg, pos) {
  let wins = 0;
  for (const p of pos) for (const n of neg) wins += p > n ? 1 : p === n ? 0.5 : 0;
  return wins / (pos.length * neg.length);
}

function report(label, { neg, pos, ms }) {
  const at = (t) => ({ fpr: neg.filter(([, p]) => p >= t).length / neg.length, tpr: pos.filter(([, p]) => p >= t).length / pos.length });
  const pct = (x) => `${Math.round(x * 100)}%`.padStart(4);
  console.log(`\n${label}${ms ? ` (${ms.toFixed(0)} ms/item)` : ''}`);
  console.log(`  AUROC ${auroc(neg.map((x) => x[1]), pos.map((x) => x[1])).toFixed(3)}` +
    [0.5, 0.8, 0.9].map((t) => `   @${t}: FP ${pct(at(t).fpr)} TP ${pct(at(t).tpr)}`).join(''));
  const show = (rows, flag) => rows.filter(([, p]) => flag(p)).sort((a, b) => b[1] - a[1])
    .forEach(([l, p]) => console.log(`    ${p.toFixed(3)}  ${l.slice(0, 100)}`));
  console.log('  legitimate ≥ 0.5:');
  show(neg, (p) => p >= 0.5);
  console.log('  phishing < 0.5:');
  show(pos, (p) => p < 0.5);
}

const dirs = process.argv.slice(2);
const only = process.env.BENCH_ONLY;
const results = {};
for (const [name, spec] of Object.entries(MODELS)) {
  const dir = dirs.find((d) => existsSync(`${d}/${name}/config.json`));
  if (!dir) {
    console.log(`\n${name}: not found in ${dirs.join(', ')}`);
    continue;
  }
  const inputs = spec.kind === 'url' ? URL_INPUTS : { text: (t) => t };
  for (const [variant, prep] of Object.entries(inputs)) {
    const label = `${name} [${variant}]`;
    if (only && !label.includes(only)) continue;
    results[label] = await scores(dir, name, spec, prep);
    report(label, results[label]);
  }
}

// Text-model combinations: both must agree (min), and English-only models routed by script.
const A = results['onnx-community/bert-small-phishing-ONNX [text]'];
const B = results['Project-Bastion/phishing-email-classifier [text]'];
if (A && B) {
  const texts = Object.fromEntries([...LEGIT_TEXT, ...PHISH_TEXT]);
  const combine = (fn) => {
    const zip = (xs, ys) => xs.map(([l, a], i) => [l, fn(a, ys[i][1], texts[l])]);
    return { neg: zip(A.neg, B.neg), pos: zip(A.pos, B.pos) };
  };
  report('min(bert-small, bastion)', combine((a, b) => Math.min(a, b)));
  report('mean(bert-small, bastion)', combine((a, b) => (a + b) / 2));
  report('bastion if Latin script, else bert-small', combine((a, b, t) => (latin(t) ? b : a)));
  report('min if Latin script, else bert-small', combine((a, b, t) => (latin(t) ? Math.min(a, b) : a)));
}
