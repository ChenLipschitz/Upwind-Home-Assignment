// Model service: runs the two ONNX phishing classifiers for the Gmail add-on.
//
//   POST /score   X-Service-Key: <secret>   {"urls": [...], "text": "..."}
//   → {"urls": [p, ...], "text": p, "ms": n}     p = P(phishing) in [0, 1]
//   GET  /health  → {"ok": true}
//
// Security: requests need the shared secret (constant-time compare). Bodies are
// size-limited and validated, never logged (only counts and latency). The models are
// loaded from local files only, so nothing is fetched at request time.
import { createServer } from 'node:http';
import { timingSafeEqual } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { env, pipeline } from '@huggingface/transformers';

const PORT = Number(process.env.PORT || 7860);
const SERVICE_KEY = process.env.SERVICE_KEY || '';
const MAX_BODY_BYTES = 64 * 1024;
const MAX_URLS = 20;
const MAX_URL_LENGTH = 2048;
const MAX_TEXT = 4000;

export const MODELS = {
  url: 'CrabInHoney/urlbert-tiny-v4-phishing-classifier',
  text: 'onnx-community/bert-small-phishing-ONNX',
};

env.allowRemoteModels = false;
env.localModelPath = process.env.MODELS_DIR || fileURLToPath(new URL('../models/', import.meta.url));

// On an inference error, the library console.error()s the input tensors: token ids that
// can be decoded back to the email text. Keep only short strings in our logs.
const consoleError = console.error.bind(console);
console.error = (...args) => consoleError(...args.filter((a) => typeof a === 'string').map((s) => s.slice(0, 300)));

// Some tokenizer configs leave model_max_length unset (HF stores ~1e30), so the pipeline
// does not truncate and inputs longer than the position embeddings crash the model (e.g.
// Hebrew text: 2,000 chars → ~1,000 tokens). So we tokenize ourselves with an explicit
// max_length = what the model supports (512 for bert-small, 64 for urlbert).
async function phishingProbability(classifier, text) {
  const { tokenizer, model } = classifier;
  const inputs = await tokenizer(text, { truncation: true, max_length: model.config.max_position_embeddings });
  const logits = Array.from((await model(inputs)).logits.data, Number);
  const max = Math.max(...logits);
  const exps = logits.map((x) => Math.exp(x - max));
  const sum = exps.reduce((a, b) => a + b, 0);
  const index = Object.entries(model.config.id2label).find(([, label]) => label === 'phishing')?.[0];
  return index === undefined ? 0 : exps[Number(index)] / sum;
}

let classifiers;
export async function loadModels() {
  classifiers ??= Promise.all([
    pipeline('text-classification', MODELS.url, { dtype: 'q8' }),
    pipeline('text-classification', MODELS.text, { dtype: 'q8' }),
  ]).then(([url, text]) => ({ url, text }));
  return classifiers;
}

/** Validated request → scores. Throws a 400-type error on bad input. */
export async function score(body) {
  if (!body || typeof body.text !== 'string' || !Array.isArray(body.urls)) throw badRequest('expected {urls: [], text: ""}');
  if (body.urls.length > MAX_URLS) throw badRequest(`at most ${MAX_URLS} urls`);
  for (const u of body.urls) {
    if (typeof u !== 'string' || u.length > MAX_URL_LENGTH || !/^https?:\/\//i.test(u)) throw badRequest('invalid url');
  }
  const { url, text } = await loadModels();
  const t0 = performance.now();
  const textScore = await phishingProbability(text, body.text.slice(0, MAX_TEXT) || ' ');
  const urlScores = [];
  for (const u of body.urls) urlScores.push(await phishingProbability(url, u));
  return { urls: urlScores, text: textScore, ms: Math.round(performance.now() - t0) };
}

function badRequest(message) {
  return Object.assign(new Error(message), { status: 400 });
}

function authorized(req) {
  const given = Buffer.from(String(req.headers['x-service-key'] || ''));
  const key = Buffer.from(SERVICE_KEY);
  return key.length > 0 && given.length === key.length && timingSafeEqual(given, key);
}

function send(res, status, obj) {
  res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(obj));
}

async function readJson(req) {
  let size = 0;
  const chunks = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) throw Object.assign(new Error('body too large'), { status: 413 });
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw badRequest('invalid JSON');
  }
}

export function createApp() {
  return createServer(async (req, res) => {
    try {
      if (req.method === 'GET' && req.url === '/health') return send(res, 200, { ok: true });
      if (req.method !== 'POST' || req.url !== '/score') return send(res, 404, { error: 'not found' });
      if (!authorized(req)) return send(res, 401, { error: 'unauthorized' });
      const result = await score(await readJson(req));
      console.log(`score: ${result.urls.length} urls in ${result.ms} ms`);
      return send(res, 200, result);
    } catch (err) {
      const status = err.status || 500;
      if (status === 500) console.error('score failed:', err.message);
      return send(res, status, { error: status === 500 ? 'internal error' : err.message });
    }
  });
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  if (!SERVICE_KEY) {
    console.error('SERVICE_KEY is not set; refusing to start.');
    process.exit(1);
  }
  await loadModels(); // fail fast if model files are missing
  createApp().listen(PORT, () => console.log(`model service listening on :${PORT}`));
}
