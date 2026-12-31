// Model service: runs the two ONNX phishing classifiers for the Gmail add-on.
//
//   POST /score   Authorization: Bearer <Google ID token>   {"urls": [...], "text": "..."}
//   → {"urls": [p, ...], "text": p, "ms": n}     p = P(phishing) in [0, 1]
//   GET  /health  → {"ok": true}
//
// Auth, per user: the add-on sends the user's Google ID token (ScriptApp.getIdentityToken()).
// It is accepted if Google signed it, it was issued for our Apps Script project (aud in
// ID_TOKEN_AUDIENCES) and it hasn't expired; ALLOWED_EMAILS can narrow it to some users, and
// removing a user from it revokes just that user. The older shared key (X-Service-Key,
// SERVICE_KEY) still works while it is set, for the switch-over; unset it afterwards.
// Bodies are size-limited and validated, never logged (only counts and latency). The models
// are loaded from local files only.
import { createServer } from 'node:http';
import { createPublicKey, timingSafeEqual, verify } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { env, pipeline } from '@huggingface/transformers';
import { urlForModel } from './url-input.mjs';

const PORT = Number(process.env.PORT || 7860);
const MAX_BODY_BYTES = 64 * 1024;
const MAX_URLS = 20;
const MAX_URL_LENGTH = 2048;
const MAX_TEXT = 4000;

// Chosen with benchmark/ (see benchmark/README.md). Files: fetch-models.mjs, pinned + SHA-256.
export const MODELS = {
  url: 'Project-Bastion/url-phishing-classifier',
  text: 'onnx-community/bert-small-phishing-ONNX',
};
// Tokens kept per input: the URL model's card recommends 128; bert-small's limit is 512.
const MAX_TOKENS = { url: 128, text: 512 };

env.allowRemoteModels = false;
env.localModelPath = process.env.MODELS_DIR || fileURLToPath(new URL('../models/', import.meta.url));

// On an inference error, the library console.error()s the input tensors: token ids that
// can be decoded back to the email text. Keep only short strings in our logs.
const consoleError = console.error.bind(console);
console.error = (...args) => consoleError(...args.filter((a) => typeof a === 'string').map((s) => s.slice(0, 300)));

// Some tokenizer configs leave model_max_length unset (HF stores ~1e30), so the pipeline
// does not truncate and inputs longer than the position embeddings crash the model (e.g.
// Hebrew text: 2,000 chars → ~1,000 tokens). So we tokenize ourselves with an explicit max_length.
async function phishingProbability(classifier, text, maxTokens) {
  const { tokenizer, model } = classifier;
  const inputs = await tokenizer(text, { truncation: true, max_length: maxTokens });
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
  const textScore = await phishingProbability(text, body.text.slice(0, MAX_TEXT) || ' ', MAX_TOKENS.text);
  const urlScores = [];
  for (const u of body.urls) urlScores.push(await phishingProbability(url, urlForModel(u), MAX_TOKENS.url));
  return { urls: urlScores, text: textScore, ms: Math.round(performance.now() - t0) };
}

function badRequest(message) {
  return Object.assign(new Error(message), { status: 400 });
}

const list = (value) => String(value || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);

/** Auth settings from the environment. */
export function authConfig(e = process.env) {
  return {
    serviceKey: e.SERVICE_KEY || '',
    audiences: String(e.ID_TOKEN_AUDIENCES || '').split(',').map((s) => s.trim()).filter(Boolean),
    allowedEmails: list(e.ALLOWED_EMAILS), // "a@x.com" or "@x.com"; empty = any user of the add-on
  };
}

const GOOGLE_CERTS = 'https://www.googleapis.com/oauth2/v3/certs';
const GOOGLE_ISSUERS = ['accounts.google.com', 'https://accounts.google.com'];
const CLOCK_SKEW_SECONDS = 60;

/** Google's signing keys (JWKS), cached for as long as Google's Cache-Control says. */
let certs = { keys: [], until: 0 };
export async function googleJwks() {
  if (Date.now() < certs.until) return certs.keys;
  const res = await fetch(GOOGLE_CERTS);
  if (!res.ok) throw new Error(`JWKS: HTTP ${res.status}`);
  const maxAge = Number((res.headers.get('cache-control') || '').match(/max-age=(\d+)/)?.[1] || 300);
  certs = { keys: (await res.json()).keys, until: Date.now() + maxAge * 1000 };
  return certs.keys;
}

const b64json = (part) => JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));

/** A Google ID token → its claims, or null if it is not valid for this service. */
export async function verifyIdToken(token, { audiences, allowedEmails }, jwks = googleJwks, now = Date.now() / 1000) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3 || !audiences.length) return null;
  let header;
  let claims;
  try {
    header = b64json(parts[0]);
    claims = b64json(parts[1]);
  } catch {
    return null;
  }
  if (header.alg !== 'RS256') return null; // never "none", never a symmetric algorithm
  const jwk = (await jwks()).find((k) => k.kid === header.kid && k.kty === 'RSA');
  if (!jwk) return null;
  const signed = verify('RSA-SHA256', Buffer.from(`${parts[0]}.${parts[1]}`), createPublicKey({ key: jwk, format: 'jwk' }),
    Buffer.from(parts[2], 'base64url'));
  if (!signed) return null;
  if (!GOOGLE_ISSUERS.includes(claims.iss) || !audiences.includes(claims.aud)) return null;
  if (!(claims.exp > now - CLOCK_SKEW_SECONDS) || !(claims.iat < now + CLOCK_SKEW_SECONDS)) return null;
  if (allowedEmails.length) {
    const email = String(claims.email || '').toLowerCase();
    if (claims.email_verified !== true || !email) return null;
    if (!allowedEmails.some((a) => (a.startsWith('@') ? email.endsWith(a) : email === a))) return null;
  }
  return claims;
}

function keyMatches(req, serviceKey) {
  const given = Buffer.from(String(req.headers['x-service-key'] || ''));
  const key = Buffer.from(serviceKey);
  return key.length > 0 && given.length === key.length && timingSafeEqual(given, key);
}

async function authorized(req, auth, jwks) {
  const bearer = String(req.headers.authorization || '').match(/^Bearer (\S+)$/)?.[1];
  if (bearer && (await verifyIdToken(bearer, auth, jwks))) return true;
  return keyMatches(req, auth.serviceKey);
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

export function createApp({ auth = authConfig(), jwks = googleJwks } = {}) {
  return createServer(async (req, res) => {
    try {
      if (req.method === 'GET' && req.url === '/health') return send(res, 200, { ok: true });
      if (req.method !== 'POST' || req.url !== '/score') return send(res, 404, { error: 'not found' });
      if (!(await authorized(req, auth, jwks))) return send(res, 401, { error: 'unauthorized' });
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
  const auth = authConfig();
  if (!auth.audiences.length && !auth.serviceKey) {
    console.error('Set ID_TOKEN_AUDIENCES (or the older SERVICE_KEY); refusing to start without auth.');
    process.exit(1);
  }
  await loadModels(); // fail fast if model files are missing
  createApp().listen(PORT, () => console.log(`model service listening on :${PORT}`));
}
