const test = require('node:test');
const assert = require('node:assert/strict');
const Features = require('../addon/Features.js');

const imp = (host) => Features.brandImpersonation(host);

test('brand impersonation: homoglyphs, typos, extra words, subdomains, punycode', () => {
  assert.equal(imp('paypa1.com').value, 1);
  assert.equal(imp('rnicrosoft.com').value, 1);
  assert.equal(imp('paypai.com').value >= 0.9, true);
  assert.equal(imp('paypal-secure-login.com').value, 0.8);
  assert.equal(imp('paypal.com.verify-account.info').value, 0.9);
  assert.equal(imp('xn--pypal-4ve.com').value, 0.8);
});

test('brand impersonation: real brand domains and unrelated domains are clean', () => {
  for (const host of ['www.paypal.com', 'mail.google.com', 'login.microsoftonline.com', 'upwind.io', 'example.com', 'groups.io', 'startups.com']) {
    assert.equal(imp(host), null, host);
  }
});

const email = (over) => ({
  messageId: 'x', subject: '', bodyText: '', bodyHtml: '', links: [], attachments: [], replyTo: null, returnPath: null,
  auth: { spf: 'pass', dkim: 'pass', dmarc: 'pass' },
  from: { name: '', address: 'a@acme.com', domain: 'acme.com' },
  ...over,
});
const rules = (over, ctx) => Features.ruleFeatures(email(over), ctx || { senderSeenBefore: true });

test('auth results map to graded values', () => {
  const f = rules({ auth: { spf: 'softfail', dkim: 'none', dmarc: 'fail' } });
  assert.equal(f.spf_fail.value, 0.6);
  assert.equal(f.dkim_fail.value, 0.4);
  assert.equal(f.dmarc_fail.value, 1);
  assert.equal(rules({ auth: null }).dmarc_fail.value, null);
});

test('DMARC pass is reassuring only for organizational domains', () => {
  assert.equal(rules({}).sender_authenticated.value, 1);
  assert.equal(rules({ from: { name: '', address: 'x@gmail.com', domain: 'gmail.com' } }).sender_authenticated.value, 0);
});

test('reply-to and return-path mismatches compare registrable domains', () => {
  assert.equal(rules({ replyTo: { address: 'b@mail.acme.com', domain: 'mail.acme.com' } }).reply_to_mismatch.value, 0);
  assert.equal(rules({ replyTo: { address: 'b@other.com', domain: 'other.com' } }).reply_to_mismatch.value, 1);
  assert.equal(rules({ returnPath: { address: 'b@sendgrid.net', domain: 'sendgrid.net' } }).return_path_mismatch.value, 1);
});

test('display name impersonation', () => {
  const brand = rules({ from: { name: 'PayPal Support', address: 'x@gmail.com', domain: 'gmail.com' } });
  assert.equal(brand.display_name_impersonation.value, 0.8);
  const addr = rules({ from: { name: 'ceo@acme.com', address: 'x@evil.top', domain: 'evil.top' } });
  assert.equal(addr.display_name_impersonation.value, 1);
  const real = rules({ from: { name: 'PayPal', address: 'service@paypal.com', domain: 'paypal.com' } });
  assert.equal(real.display_name_impersonation.value, 0);
});

test('unknown sender is "not evaluated" when history is unavailable', () => {
  assert.equal(rules({}, {}).unknown_sender.value, null);
  assert.equal(rules({}, { senderSeenBefore: false }).unknown_sender.value, 1);
});

const L = (href, text) => ({ href, text: text || '', host: new URL(href).hostname });

test('link text mismatch, softened for known mail-tracking services', () => {
  assert.equal(rules({ links: [L('https://evil.top/x', 'www.paypal.com')] }).link_text_mismatch.value, 1);
  assert.equal(rules({ links: [L('https://acme.us1.list-manage.com/track', 'acme.com')] }).link_text_mismatch.value, 0.3);
  assert.equal(rules({ links: [L('https://www.acme.com/x', 'acme.com')] }).link_text_mismatch.value, 0);
  assert.equal(rules({ links: [L('https://evil.top/x', 'Click here')] }).link_text_mismatch.value, 0);
});

test('suspicious URL structure takes the strongest signal', () => {
  const v = (href) => rules({ links: [L(href)] }).suspicious_url.value;
  assert.equal(v('http://192.168.1.5/login'), 1);
  assert.equal(v('https://www.paypal.com@evil.top/'), 1);
  assert.equal(v('https://bit.ly/x'), 0.5);
  assert.equal(v('https://metamask-restore.web.app/'), 0.8);
  assert.equal(v('https://shop.example.xyz/'), 0.5);
  assert.equal(v('https://www.acme.com/page'), 0);
});

test('attachments: executables, double extensions, macros, HTML, archives', () => {
  const v = (name) => rules({ attachments: [{ name }] }).dangerous_attachment.value;
  assert.equal(v('invoice.pdf.exe'), 1);
  assert.equal(v('setup.msi'), 1);
  assert.equal(v('report.docm'), 0.8);
  assert.equal(v('login.html'), 0.8);
  assert.equal(v('photos.iso'), 0.9);
  assert.equal(v('files.zip'), 0.3);
  assert.equal(v('report.pdf'), 0);
});

test('pressure language scales with distinct phrases and is capped', () => {
  assert.equal(rules({ bodyText: 'Hello there' }).pressure_language.value, 0);
  const f = rules({ subject: 'URGENT', bodyText: 'Verify your account within 24 hours, unusual activity detected' });
  assert.equal(f.pressure_language.value, 1);
  assert.match(f.pressure_language.evidence, /"urgent"/);
});

test('html form and password fields', () => {
  assert.equal(rules({ bodyHtml: '<form action="https://x">' }).html_form.value, 1);
  assert.equal(rules({ bodyHtml: '<p>hi</p>' }).html_form.value, 0);
});

test('model features skip known infrastructure links and keep missing as null', () => {
  const none = Features.modelFeatures(null);
  assert.equal(none.url_model.value, null);
  const m = Features.modelFeatures({ urls: [{ url: 'https://click.list-manage.com/x', p: 0.99 }, { url: 'https://evil.top/', p: 0.7 }], text: 0.2 });
  assert.equal(m.url_model.value, 0.7);
  assert.match(m.url_model.evidence, /evil\.top/);
  assert.equal(m.text_model.value, 0.2);
});

test('intel features', () => {
  const f = Features.intelFeatures({ reputation: { checked: true, hits: [] }, domainAges: { checked: true, ages: { 'new.top': 4, 'old.com': 4000 } } });
  assert.equal(f.threat_intel.value, 0);
  assert.equal(f.new_domain.value, 1);
  assert.match(f.new_domain.evidence, /new\.top.*4 days/);
  assert.equal(Features.intelFeatures({}).threat_intel.value, null);
});

test('display-name impersonation still fires when the name is MIME-encoded', () => {
  const Parse = require('../addon/Parse.js');
  const from = Parse.parseAddress('=?UTF-8?B?UGF5UGFsIFN1cHBvcnQ=?= <help@gmail.com>');
  assert.equal(rules({ from }).display_name_impersonation.value, 0.8);
});

test('brand impersonation: brand words only count as whole tokens, and brand-owned domains are clean', () => {
  for (const host of ['zoominfo.com', 'purchase.com', 'metamask.io', 'googlegroups.com', 'chasecenter.com', 'pineapple.com', 'upstart.com']) {
    assert.equal(imp(host), null, host);
  }
  assert.equal(imp('chase-alerts.com').value, 0.8);
  assert.equal(imp('paypa1-secure.com').value, 1); // look-alike token
  assert.equal(imp('login.paypal.com.zoominfo.com').value, 0.9); // brand in a subdomain still counts
});

test('a redirect-wrapped link is judged by its real destination', () => {
  const Parse = require('../addon/Parse.js');
  const links = Parse.extractLinks('<a href="https://www.google.com/url?q=https://evil.xyz/login">paypal.com</a>', '');
  const f = rules({ links });
  assert.equal(f.link_text_mismatch.value, 1);
  assert.match(f.link_text_mismatch.evidence, /evil\.xyz.*www\.google\.com redirect/);
  const m = Features.modelFeatures({ urls: [{ url: links[0].href, p: 0.97 }], text: 0.1 });
  assert.equal(m.url_model.value, 0.97);
});

test('URL model skips a verified brand sender\'s own links, never an arbitrary domain\'s', () => {
  const scores = { urls: [{ url: 'https://c.gle/ANiao5qL1c8yW3X7kQ2b9vT0', p: 0.997 }], text: 0.1 };
  const google = { auth: { spf: 'pass', dkim: 'pass', dmarc: 'pass' }, from: { address: 'no-reply@google.com', domain: 'google.com' } };
  assert.equal(Features.modelFeatures(scores, google).url_model.value, 0);
  // Spoofed: same From, DMARC fails.
  assert.equal(Features.modelFeatures(scores, { ...google, auth: { dmarc: 'fail' } }).url_model.value, 0.997);
  // Any domain can pass DMARC: an attacker's own domain linking to itself still gets scored.
  const attacker = { auth: { dmarc: 'pass' }, from: { address: 'x@account-review.com', domain: 'account-review.com' } };
  const self = { urls: [{ url: 'https://account-review.com/login', p: 0.98 }], text: 0.1 };
  assert.equal(Features.modelFeatures(self, attacker).url_model.value, 0.98);
  // A brand sender linking elsewhere is scored too.
  const elsewhere = { urls: [{ url: 'https://evil.xyz/login', p: 0.98 }], text: 0.1 };
  assert.equal(Features.modelFeatures(elsewhere, google).url_model.value, 0.98);
});
