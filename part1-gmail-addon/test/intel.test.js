// Intel.js uses Apps Script globals, so it runs here in a vm context with stubbed services.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const crypto = require('node:crypto');

const ADDON = path.join(__dirname, '..', 'addon');
const manifest = JSON.parse(fs.readFileSync(path.join(ADDON, 'appsscript.json'), 'utf8'));

function memoryCache() {
  const store = {};
  return {
    getAll: (keys) => Object.fromEntries(keys.filter((k) => k in store).map((k) => [k, store[k]])),
    put: (k, v) => { store[k] = v; },
  };
}

function response(code, body) {
  return { getResponseCode: () => code, getContentText: () => JSON.stringify(body) };
}

/** Loads Intel.js with fetchAll stubbed by `fetchAll(requests)`; returns the context. */
function loadIntel(fetchAll, { config = {}, idToken = 'id.token.sig', clock } = {}) {
  const scriptCache = memoryCache();
  const userCache = memoryCache();
  const calls = [];
  const ctx = vm.createContext({
    console: { warn() {} },
    Features: require('../addon/Features.js'),
    Parse: require('../addon/Parse.js'),
    CacheService: { getScriptCache: () => scriptCache, getUserCache: () => userCache },
    UrlFetchApp: { fetchAll: (requests) => { calls.push(requests); return fetchAll(requests); } },
    Utilities: {
      DigestAlgorithm: { SHA_256: 'sha256' },
      computeDigest: (_, s) => [...crypto.createHash('sha256').update(s).digest()],
      base64EncodeWebSafe: (bytes) => Buffer.from(bytes).toString('base64url'),
    },
    getConfig: (k) => ({ SAFE_BROWSING_API_KEY: 'sb-key', URLHAUS_AUTH_KEY: 'uh-key', MODEL_SERVICE_URL: 'https://models.example', ...config })[k],
    ScriptApp: { getIdentityToken: () => idToken },
    domainsForAgeCheck: () => ['evil.xyz'],
    ...(clock ? { Date: { now: clock } } : {}),
  });
  vm.runInContext(fs.readFileSync(path.join(ADDON, 'Intel.js'), 'utf8'), ctx);
  ctx.calls = calls;
  return ctx;
}

const email = { messageId: 'm1', subject: 'hi', bodyText: 'hello', links: [{ href: 'https://evil.xyz/login', text: '', host: 'evil.xyz' }] };

function answer(req) {
  if (req.url.includes('safebrowsing')) return response(200, { matches: [{ threat: { url: 'https://evil.xyz/login' }, threatType: 'SOCIAL_ENGINEERING' }] });
  if (req.url.includes('/score')) return response(200, { urls: [0.9], text: 0.2 });
  if (req.url.includes('urlhaus')) return response(200, { query_status: 'no_results' });
  return response(200, { events: [{ eventAction: 'registration', eventDate: new Date().toISOString() }] });
}

test('every RDAP server and fixed API host is in the manifest urlFetchWhitelist', () => {
  const ctx = loadIntel(() => []);
  const allowed = (url) => manifest.urlFetchWhitelist.some((prefix) => url.startsWith(prefix));
  const config = vm.createContext({});
  vm.runInContext(fs.readFileSync(path.join(ADDON, 'Config.js'), 'utf8'), config);
  const fixed = ['https://safebrowsing.googleapis.com/v4/threatMatches:find', 'https://urlhaus-api.abuse.ch/v1/url/',
    config.CONFIG_DEFAULTS.MODEL_SERVICE_URL + '/score'];
  for (const url of Object.values(ctx.RDAP_SERVERS).concat(fixed)) assert.ok(allowed(url), `${url} is not whitelisted`);
});

test('a failing best-effort source does not cost the email its models and Safe Browsing', () => {
  const ctx = loadIntel((requests) => {
    if (requests.some((r) => r.url.includes('rdap'))) throw new Error('DNS error: rdap.centralnic.com');
    return requests.map(answer);
  });
  const out = ctx.lookupSignals(email);
  assert.equal(ctx.calls.length, 2); // the full batch, then the core signals alone
  assert.deepEqual(JSON.parse(JSON.stringify(out.models)), { urls: [{ url: 'https://evil.xyz/login', p: 0.9 }], text: 0.2 });
  assert.equal(out.reputation.checked, true);
  assert.equal(out.reputation.hits[0].source, 'Google Safe Browsing');
  assert.equal(out.domainAges.checked, false); // RDAP stays "not evaluated"
});

test('one batch when nothing fails', () => {
  const ctx = loadIntel((requests) => requests.map(answer));
  const out = ctx.lookupSignals(email);
  assert.equal(ctx.calls.length, 1);
  assert.equal(out.domainAges.ages['evil.xyz'], 0);
});

test('the Safe Browsing key travels in a header, not the URL', () => {
  const ctx = loadIntel((requests) => requests.map(answer));
  ctx.lookupSignals(email);
  const sb = ctx.calls[0].find((r) => r.url.includes('safebrowsing'));
  assert.ok(!sb.url.includes('sb-key'));
  assert.equal(sb.headers['X-Goog-Api-Key'], 'sb-key');
});

test('the model service gets the user\'s ID token; the shared key only while it is configured', () => {
  const modelRequest = (opts) => {
    const ctx = loadIntel((requests) => requests.map(answer), opts);
    ctx.lookupSignals(email);
    const r = ctx.calls[0].find((req) => req.url.endsWith('/score'));
    return r && JSON.parse(JSON.stringify(r));
  };
  assert.deepEqual(modelRequest().headers, { Authorization: 'Bearer id.token.sig' });
  assert.deepEqual(modelRequest({ config: { MODEL_SERVICE_KEY: 'mk' } }).headers, { Authorization: 'Bearer id.token.sig', 'X-Service-Key': 'mk' });
  assert.equal(modelRequest({ idToken: null }), undefined); // no token, no key: the models are skipped
});

test('no retry when the failed batch already used up the time (a timeout, not a quick error)', () => {
  let now = 0;
  const ctx = loadIntel((requests) => {
    now += 25000; // the batch hung for 25 s before failing
    if (requests.some((r) => r.url.includes('rdap'))) throw new Error('Timeout');
    return requests.map(answer);
  }, { clock: () => now });
  const out = ctx.lookupSignals(email);
  assert.equal(ctx.calls.length, 1);
  assert.equal(out.models, null);
});
