const test = require('node:test');
const assert = require('node:assert/strict');
const { trimToBytes_, utf8Length_, SEEN_MAX_BYTES } = require('../addon/Settings.js');

const PROPERTY_VALUE_LIMIT = 9 * 1024; // Apps Script quota: "Properties value size: 9 KB / val"

test('the seen map stays under the property size limit however many senders arrive', () => {
  const seen = {};
  for (let i = 0; i < 2000; i++) {
    seen[`someone.with.a.long.name${i}@newsletter-${i}.example.com`] = `18c${i.toString(16).padStart(13, '0')}`;
    trimToBytes_(seen, SEEN_MAX_BYTES);
    assert.ok(utf8Length_(JSON.stringify(seen)) <= SEEN_MAX_BYTES);
  }
  assert.ok(SEEN_MAX_BYTES < PROPERTY_VALUE_LIMIT);
  const keys = Object.keys(seen);
  assert.ok(keys.length > 50, `kept ${keys.length}`);
  assert.match(keys[keys.length - 1], /name1999@/); // the newest sender is kept, the oldest dropped
  assert.ok(!('someone.with.a.long.name0@newsletter-0.example.com' in seen));
});

test('utf8Length_ counts bytes, not UTF-16 units', () => {
  assert.equal(utf8Length_('abc'), 3);
  assert.equal(utf8Length_('חן'), 4);
  assert.equal(utf8Length_('😀'), 4);
  assert.equal(utf8Length_('\ud800'), 3); // a lone surrogate is written as U+FFFD
  assert.equal(utf8Length_('חן😀a'), Buffer.byteLength('חן😀a'));
});

test('a full list refuses new entries instead of silently dropping old ones', () => {
  const store = {};
  global.PropertiesService = { getUserProperties: () => ({ getProperty: (k) => store[k] ?? null, setProperty: (k, v) => { store[k] = v; } }) };
  global.Parse = require('../addon/Parse.js');
  const { addToList, getSettings } = require('../addon/Settings.js');
  let added = 0;
  try {
    for (;;) {
      addToList('blocklist', `someone.with.a.long.address${added}@some-long-domain-name-${added}.example.com`);
      added++;
    }
  } catch (err) {
    assert.match(err.message, /blocklist is full\. Remove an entry first/);
  }
  const list = getSettings().blocklist;
  assert.equal(list.length, added);
  assert.ok(utf8Length_(store.blocklist) <= SEEN_MAX_BYTES);
  assert.ok(list.includes('someone.with.a.long.address0@some-long-domain-name-0.example.com')); // oldest kept
});
