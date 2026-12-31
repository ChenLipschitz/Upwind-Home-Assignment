const test = require('node:test');
const assert = require('node:assert/strict');
const Parse = require('../addon/Parse.js');

const RAW = [
  'Authentication-Results: evil.example; spf=pass; dkim=pass; dmarc=pass',
  'Authentication-Results: mx.google.com;',
  '       dkim=pass header.i=@other.com header.s=s1;',
  '       dkim=fail header.i=@paypa1.com;',
  '       spf=softfail (google.com: domain of x@paypa1.com does not designate 1.2.3.4) smtp.mailfrom=x@paypa1.com;',
  '       dmarc=fail (p=NONE sp=NONE dis=NONE) header.from=paypa1.com',
  'From: "PayPal Service" <service@paypa1.com>',
  'Subject: hi',
  '',
  'body: not a header',
].join('\r\n');

test('parseHeaders unfolds continuation lines and stops at the body', () => {
  const h = Parse.parseHeaders(RAW);
  assert.equal(h.length, 4);
  assert.match(h[1].value, /^mx\.google\.com; dkim=pass/);
});

test('parseAuthResults trusts only Gmail\'s own header', () => {
  const auth = Parse.parseAuthResults(Parse.parseHeaders(RAW));
  assert.deepEqual(auth, { spf: 'softfail', dkim: 'pass', dmarc: 'fail' });
  const spoofedOnly = Parse.parseHeaders('Authentication-Results: evil.example; spf=pass; dmarc=pass\r\n\r\n');
  assert.equal(Parse.parseAuthResults(spoofedOnly), null);
});

test('parseAddress handles display names and bare addresses', () => {
  assert.deepEqual(Parse.parseAddress('"PayPal Service" <Service@PayPa1.com>'),
    { name: 'PayPal Service', address: 'service@paypa1.com', domain: 'paypa1.com' });
  assert.deepEqual(Parse.parseAddress('a@b.co.uk'), { name: '', address: 'a@b.co.uk', domain: 'b.co.uk' });
  assert.equal(Parse.parseAddress('<>'), null);
});

test('registrableDomain handles multi-part and hosting suffixes', () => {
  assert.equal(Parse.registrableDomain('mail.paypal.co.uk'), 'paypal.co.uk');
  assert.equal(Parse.registrableDomain('a.b.paypal.com'), 'paypal.com');
  assert.equal(Parse.registrableDomain('metamask-restore.web.app'), 'metamask-restore.web.app');
  assert.equal(Parse.registrableDomain('192.168.1.5'), '192.168.1.5');
});

test('hostOf strips userinfo and port', () => {
  assert.equal(Parse.hostOf('https://paypal.com@evil.top:8080/x'), 'evil.top');
  assert.equal(Parse.hostOf('http://[::1]/x'), '[::1]');
});

test('extractLinks pairs href with visible text and adds bare plain-text URLs', () => {
  const html = '<p>Go to <a class="x" href="https://evil.top/login?a=1&amp;b=2"><b>www.paypal.com</b></a></p>';
  const links = Parse.extractLinks(html, 'Also https://bit.ly/abc and mailto:x@y.z');
  assert.deepEqual(links, [
    { href: 'https://evil.top/login?a=1&b=2', text: 'www.paypal.com', host: 'evil.top' },
    { href: 'https://bit.ly/abc', text: '', host: 'bit.ly' },
  ]);
});

test('RFC 2047 encoded display names are decoded before any check', () => {
  assert.deepEqual(Parse.parseAddress('=?UTF-8?B?15fXnyDXnNeZ16TXqdeZ16U=?= <chenlipy@gmail.com>'),
    { name: 'חן ליפשיץ', address: 'chenlipy@gmail.com', domain: 'gmail.com' });
  assert.equal(Parse.decodeMimeWords('=?utf-8?q?PayPal_Support?='), 'PayPal Support');
  assert.equal(Parse.decodeMimeWords('=?UTF-8?B?UGF5?= =?UTF-8?B?UGFs?= Team'), 'PayPal Team');
  assert.equal(Parse.decodeMimeWords('=?ISO-8859-1?Q?Caf=E9?='), 'Café');
  assert.equal(Parse.decodeMimeWords('plain name'), 'plain name');
});

test('extractLinks unwraps redirectors to the real destination', () => {
  const html = [
    '<a href="https://www.google.com/url?q=https://evil.xyz/login&amp;sa=D">paypal.com</a>',
    '<a href="https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil.top%2Fa&amp;data=x">b</a>',
    '<a href="https://urldefense.com/v3/__https://evil.icu/x__;!!abc$">c</a>',
    '<a href="https://urldefense.proofpoint.com/v2/url?u=https-3A__evil.click_p&amp;d=x">d</a>',
    '<a href="https://www.google.com/search?q=https://x.com">search</a>',
  ].join('');
  const links = Parse.extractLinks(html, 'https://www.google.com/url?q=https://evil.xyz/login&sa=D');
  assert.deepEqual(links.map((l) => [l.href, l.host, l.via]), [
    ['https://evil.xyz/login', 'evil.xyz', 'www.google.com'],
    ['https://evil.top/a', 'evil.top', 'eur01.safelinks.protection.outlook.com'],
    ['https://evil.icu/x', 'evil.icu', 'urldefense.com'],
    ['https://evil.click/p', 'evil.click', 'urldefense.proofpoint.com'],
    ['https://www.google.com/search?q=https://x.com', 'www.google.com', undefined], // not a redirector
  ]); // the bare plain-text copy of the first link is not added twice
});

test('unwrapRedirect follows nested wrappers and keeps non-http targets wrapped', () => {
  const inner = encodeURIComponent('https://www.google.com/url?q=https://evil.xyz');
  assert.deepEqual(Parse.unwrapRedirect(`https://nam02.safelinks.protection.outlook.com/?url=${inner}`),
    { href: 'https://evil.xyz', via: 'nam02.safelinks.protection.outlook.com' });
  const js = 'https://www.google.com/url?q=javascript:alert(1)';
  assert.deepEqual(Parse.unwrapRedirect(js), { href: js, via: null });
});
