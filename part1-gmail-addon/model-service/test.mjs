// Runs the real models (fetched by fetch-models.mjs into ../models) on benchmark/samples.mjs,
// plus the HTTP layer (auth, validation).
import test from 'node:test';
import assert from 'node:assert/strict';
import { LEGIT_URLS, PHISHING_URLS } from './benchmark/samples.mjs';
import { urlForModel } from './url-input.mjs';

process.env.SERVICE_KEY = 'test-key-0123456789';
const { score, createApp } = await import('./server.mjs');

function auroc(neg, pos) {
  let wins = 0;
  for (const p of pos) for (const n of neg) wins += p > n ? 1 : p === n ? 0.5 : 0;
  return wins / (pos.length * neg.length);
}

async function urlScores(urls) {
  const out = [];
  for (let i = 0; i < urls.length; i += 20) out.push(...(await score({ urls: urls.slice(i, i + 20), text: 'x' })).urls);
  return out;
}

test('URL model on the benchmark: catches every phishing URL, ranks them above legitimate links', async () => {
  const legit = await urlScores(LEGIT_URLS);
  const phish = await urlScores(PHISHING_URLS);
  phish.forEach((p, i) => assert.ok(p > 0.5, `missed ${PHISHING_URLS[i]} → ${p}`));
  assert.ok(auroc(legit, phish) >= 0.97, `AUROC ${auroc(legit, phish)}`);
  const falseAlarms = legit.filter((p) => p >= 0.5).length / legit.length;
  assert.ok(falseAlarms <= 0.25, `${Math.round(falseAlarms * 100)}% of legitimate links flagged`);
});

test('URL model ignores opaque tokens: a tracking id is not a phishing signal', async () => {
  const [plain, tokened] = await urlScores([
    'https://myaccount.google.com/notifications',
    'https://myaccount.google.com/notifications?ref=ANiao5qL1c8yW3X7kQ2b9vT0eR4uYzN1mP6sH8dF&utm_source=email',
  ]);
  assert.ok(plain < 0.5 && Math.abs(plain - tokened) < 1e-6, `${plain} vs ${tokened}`);
});

test('urlForModel keeps origin and path, collapses tokens, drops query and fragment', () => {
  assert.equal(urlForModel('https://Notifications.Google.com/g/p/ANiao5qL1c8yW3X7kQ2b9vT0?x=1#y'), 'https://notifications.google.com/g/p/x');
  assert.equal(urlForModel('http://bakery.com/wp-content/plugins/office365/index.php?id=7'), 'http://bakery.com/wp-content/plugins/office365/index.php');
  assert.equal(urlForModel('https://evil.xyz'), 'https://evil.xyz/');
  assert.equal(urlForModel('https://a.com/verification-required/login'), 'https://a.com/verification-required/login'); // words, not tokens
});

test('text model separates phishing wording from a normal note', async () => {
  const lunch = await score({ urls: [], text: 'Hi all, lunch on Thursday is moved to 1pm because of the product review.' });
  const phish = await score({ urls: [], text: 'Your account has been suspended due to unusual activity. Verify your identity within 24 hours or it will be closed.' });
  assert.ok(lunch.text < 0.2 && phish.text > 0.9, `lunch ${lunch.text}, phish ${phish.text}`);
});

test('long non-English text and long URLs are truncated, not crashing (regression)', async () => {
  const hebrew = 'שלום, זוהי הודעה ארוכה בעברית עם קישור לאימות החשבון שלך. '.repeat(40);
  const r = await score({ urls: ['https://example.com/' + 'a/'.repeat(400)], text: hebrew.slice(0, 4000) });
  assert.equal(typeof r.text, 'number');
  assert.equal(r.urls.length, 1);
});

test('input validation', async () => {
  await assert.rejects(score({ urls: ['javascript:alert(1)'], text: '' }), /invalid url/);
  await assert.rejects(score({ urls: new Array(21).fill('https://a.com'), text: '' }), /at most 20/);
  await assert.rejects(score({ text: 'x' }), /expected/);
});

test('HTTP: auth required, health open', async () => {
  const server = createApp().listen(0);
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    assert.equal((await fetch(`${base}/health`)).status, 200);
    const body = JSON.stringify({ urls: [], text: 'hi' });
    assert.equal((await fetch(`${base}/score`, { method: 'POST', body })).status, 401);
    assert.equal((await fetch(`${base}/score`, { method: 'POST', body, headers: { 'X-Service-Key': 'wrong-key-0123456789' } })).status, 401);
    const ok = await fetch(`${base}/score`, { method: 'POST', body, headers: { 'X-Service-Key': process.env.SERVICE_KEY } });
    assert.equal(ok.status, 200);
    assert.equal(typeof (await ok.json()).text, 'number');
  } finally {
    server.close();
  }
});

// ---------------------------------------------------------------- per-user auth (Google ID tokens)
import { generateKeyPairSync, sign as rsaSign } from 'node:crypto';
const { verifyIdToken } = await import('./server.mjs');

const AUD = '1006058827877-abc.apps.googleusercontent.com';
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwks = async () => [{ ...publicKey.export({ format: 'jwk' }), kid: 'k1', alg: 'RS256', use: 'sig' }];
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const now = () => Math.floor(Date.now() / 1000);
function idToken(claims = {}, header = {}) {
  const h = b64({ alg: 'RS256', kid: 'k1', typ: 'JWT', ...header });
  const p = b64({ iss: 'https://accounts.google.com', aud: AUD, email: 'chenlipy@gmail.com', email_verified: true, iat: now(), exp: now() + 3600, ...claims });
  return `${h}.${p}.${rsaSign('RSA-SHA256', Buffer.from(`${h}.${p}`), privateKey).toString('base64url')}`;
}
const AUTH = { audiences: [AUD], allowedEmails: [], serviceKey: '' };

test('ID token: accepted only when Google-signed, for our audience, unexpired', async () => {
  assert.ok(await verifyIdToken(idToken(), AUTH, jwks));
  assert.equal(await verifyIdToken(idToken({ aud: 'someone-elses-client-id' }), AUTH, jwks), null);
  assert.equal(await verifyIdToken(idToken({ iss: 'https://evil.example' }), AUTH, jwks), null);
  assert.equal(await verifyIdToken(idToken({ exp: now() - 120 }), AUTH, jwks), null);
  assert.equal(await verifyIdToken(idToken({}, { kid: 'unknown' }), AUTH, jwks), null);
  const [h, , s] = idToken().split('.');
  assert.equal(await verifyIdToken(`${h}.${b64({ aud: AUD, iss: 'accounts.google.com', exp: now() + 99, iat: now() })}.${s}`, AUTH, jwks), null); // tampered claims
  const none = `${b64({ alg: 'none', kid: 'k1' })}.${idToken().split('.')[1]}.`;
  assert.equal(await verifyIdToken(none, AUTH, jwks), null);
  for (const junk of ['', 'a.b', 'x.y.z', '...']) assert.equal(await verifyIdToken(junk, AUTH, jwks), null);
  assert.equal(await verifyIdToken(idToken(), { ...AUTH, audiences: [] }, jwks), null); // no audience configured
});

test('ID token: ALLOWED_EMAILS narrows access to listed users or domains', async () => {
  const only = (allowedEmails) => ({ ...AUTH, allowedEmails });
  assert.ok(await verifyIdToken(idToken(), only(['chenlipy@gmail.com']), jwks));
  assert.ok(await verifyIdToken(idToken({ email: 'noa@upwind.io' }), only(['@upwind.io']), jwks));
  assert.equal(await verifyIdToken(idToken({ email: 'eve@gmail.com' }), only(['chenlipy@gmail.com', '@upwind.io']), jwks), null);
  assert.equal(await verifyIdToken(idToken({ email_verified: false }), only(['chenlipy@gmail.com']), jwks), null);
});

test('HTTP: a valid ID token or (while set) the old key is accepted, nothing else', async () => {
  const body = JSON.stringify({ urls: [], text: 'hi' });
  const post = async (base, headers) => (await fetch(`${base}/score`, { method: 'POST', body, headers })).status;
  const tokenOnly = createApp({ auth: AUTH, jwks }).listen(0);
  const both = createApp({ auth: { ...AUTH, serviceKey: 'legacy-key-0123456789' }, jwks }).listen(0);
  const url = (s) => `http://127.0.0.1:${s.address().port}`;
  try {
    assert.equal(await post(url(tokenOnly), { Authorization: `Bearer ${idToken()}` }), 200);
    assert.equal(await post(url(tokenOnly), { Authorization: `Bearer ${idToken({ aud: 'other' })}` }), 401);
    assert.equal(await post(url(tokenOnly), { 'X-Service-Key': 'legacy-key-0123456789' }), 401); // key unset: refused
    assert.equal(await post(url(both), { 'X-Service-Key': 'legacy-key-0123456789' }), 200);
    assert.equal(await post(url(both), {}), 401);
  } finally {
    tokenOnly.close();
    both.close();
  }
});
