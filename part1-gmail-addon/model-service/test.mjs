// Runs the real models (from ../models) on the same acceptance samples as
// scripts/prepare_models.py, plus the HTTP layer (auth, validation).
import test from 'node:test';
import assert from 'node:assert/strict';

process.env.SERVICE_KEY = 'test-key-0123456789';
const { score, createApp } = await import('./server.mjs');

test('URL model: benign vs phishing URLs (with scheme)', async () => {
  const benign = ['https://www.google.com/search?q=weather', 'https://github.com/login', 'https://www.paypal.com/myaccount/summary'];
  const phishing = ['http://paypa1-secure-login.xyz/verify/account.php', 'https://drive-google.com/file/d/xyz/view'];
  const r = await score({ urls: [...benign, ...phishing], text: 'hello' });
  r.urls.slice(0, benign.length).forEach((p, i) => assert.ok(p < 0.5, `${benign[i]} → ${p}`));
  r.urls.slice(benign.length).forEach((p, i) => assert.ok(p > 0.5, `${phishing[i]} → ${p}`));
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
