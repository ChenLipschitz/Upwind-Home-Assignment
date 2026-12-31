const test = require('node:test');
const assert = require('node:assert/strict');
const Features = require('../addon/Features.js');
const Scoring = require('../addon/Scoring.js');
const fixtures = require('./fixtures/emails.js');

function run(fx, { models = true, intel, listStatus } = {}) {
  const features = Object.assign(
    Features.ruleFeatures(fx.email, { senderSeenBefore: fx.seen }),
    Features.intelFeatures(intel || { reputation: { checked: true, hits: [] }, domainAges: { checked: true, ages: {} } }),
    Features.modelFeatures(models ? fx.models : null, fx.email)
  );
  const senderVerified = !!fx.email.auth && fx.email.auth.dmarc === 'pass';
  return Scoring.scoreEmail(features, { listStatus, senderVerified, sensitivity: 'normal' });
}

for (const [name, fx] of Object.entries(fixtures)) {
  test(`golden: ${name} → ${fx.expected.withModels} (models down: ${fx.expected.modelsDown})`, () => {
    const full = run(fx);
    const degraded = run(fx, { models: false });
    assert.equal(full.verdict, fx.expected.withModels, `score ${full.score}: ${JSON.stringify(full.reasons.map((r) => r.id))}`);
    assert.equal(degraded.verdict, fx.expected.modelsDown, `models-down score ${degraded.score}: ${JSON.stringify(degraded.reasons.map((r) => r.id))}`);
    assert.equal(full.modelsEvaluated, true);
    assert.equal(degraded.modelsEvaluated, false);
  });
}

test('a clean email with nothing evaluated scores ~5', () => {
  assert.equal(Scoring.scoreEmail({}).score, 5);
});

test('no single model output can flag an email on its own', () => {
  const r = Scoring.scoreEmail({ text_model: { value: 1, evidence: '' } });
  assert.equal(r.verdict, 'SAFE');
  const u = Scoring.scoreEmail({ url_model: { value: 1, evidence: '' } });
  assert.equal(u.verdict, 'SAFE');
});

test('near-conclusive signals reach Suspicious alone', () => {
  for (const id of ['lookalike_sender', 'dangerous_attachment']) {
    assert.equal(Scoring.scoreEmail({ [id]: { value: 1, evidence: '' } }).verdict, 'SUSPICIOUS', id);
  }
});

test('threat-intel hit raises the score to at least 90', () => {
  const intel = { reputation: { checked: true, hits: [{ url: 'https://securityweekly.us1.list-manage.com/x', source: 'Google Safe Browsing', threat: 'SOCIAL_ENGINEERING' }] }, domainAges: { checked: true, ages: {} } };
  const r = run(fixtures.newsletter, { intel });
  assert.equal(r.score, 90);
  assert.match(r.overrides[0], /blocklist/);
});

test('user lists override the score', () => {
  assert.equal(run(fixtures.teamLunch, { listStatus: 'blocked' }).score, 100);
  const trusted = run(fixtures.becFreemail, { listStatus: 'trusted' }); // DMARC pass
  assert.equal(trusted.score, 20);
  assert.equal(trusted.verdict, 'SAFE');
});

test('the trusted list does not apply when DMARC does not verify the sender', () => {
  // A spoofed From: on a trusted domain must not turn a phish Safe.
  const plain = run(fixtures.paypalLookalike);
  const trusted = run(fixtures.paypalLookalike, { listStatus: 'trusted' });
  assert.equal(trusted.score, plain.score);
  assert.equal(trusted.verdict, 'MALICIOUS');
  assert.match(trusted.overrides[0], /DMARC did not verify/);
});

test('a threat-intel hit wins over the trusted list', () => {
  const intel = { reputation: { checked: true, hits: [{ url: 'https://evil.xyz/login', source: 'Google Safe Browsing', threat: 'SOCIAL_ENGINEERING' }] }, domainAges: { checked: true, ages: {} } };
  const r = run(fixtures.becFreemail, { intel, listStatus: 'trusted' }); // DMARC pass, so the cap applies first
  assert.equal(r.score, 90);
  assert.equal(r.verdict, 'MALICIOUS');
  assert.deepEqual(r.overrides.map((o) => o.split(':')[0]), ['Capped at 20', 'Raised to 90']);
});

test('missing signals are reported as not evaluated, not as passed', () => {
  const r = run(fixtures.teamLunch, { intel: {}, models: false });
  const ids = r.notEvaluated.map((n) => n.id);
  assert.ok(ids.includes('threat_intel') && ids.includes('new_domain') && ids.includes('text_model'));
  assert.ok(!r.contributions.some((c) => c.id === 'threat_intel'));
});

test('reasons are ordered by contribution and carry evidence', () => {
  const r = run(fixtures.paypalLookalike, { models: false });
  assert.equal(r.reasons[0].id, 'lookalike_sender');
  assert.match(r.reasons[0].evidence, /paypa1\.com.*PayPal/);
  for (let i = 1; i < r.reasons.length; i++) assert.ok(r.reasons[i - 1].contribution >= r.reasons[i].contribution);
});

test('sensitivity moves the bands', () => {
  assert.equal(Scoring.verdictFor(35, 'normal'), 'SUSPICIOUS');
  assert.equal(Scoring.verdictFor(35, 'low'), 'SAFE');
  assert.equal(Scoring.verdictFor(55, 'high'), 'MALICIOUS');
});
