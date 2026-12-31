/**
 * Per-user state in UserProperties (private to each user of the add-on):
 * blocklist / trusted list, sensitivity, scan history, senders seen before.
 * History stores no subjects or bodies.
 */
var LIST_MAX = 200;
var HISTORY_MAX = 20;
// A user property value can hold at most 9 KB, and an oversized write throws. Bound the
// "seen" map and the lists by their serialized size (with headroom), not by entry count.
var SEEN_MAX_BYTES = 8000;
var LIST_MAX_BYTES = 8000;

function userProps_() {
  return PropertiesService.getUserProperties();
}

function readJson_(key, fallback) {
  try {
    var v = userProps_().getProperty(key);
    return v ? JSON.parse(v) : fallback;
  } catch (err) {
    return fallback;
  }
}

function writeJson_(key, value) {
  userProps_().setProperty(key, JSON.stringify(value));
}

function getSettings() {
  return {
    blocklist: readJson_('blocklist', []),
    trusted: readJson_('trusted', []),
    sensitivity: userProps_().getProperty('sensitivity') || 'normal',
  };
}

function setSensitivity(level) {
  if (!Scoring.BANDS[level]) throw new Error('Unknown sensitivity');
  userProps_().setProperty('sensitivity', level);
}

/** Accepts "user@domain.com" or "domain.com"; returns the normalized entry or null. */
function normalizeListEntry(value) {
  var v = String(value || '').trim().toLowerCase();
  if (/^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/.test(v)) return v;
  if (/^([a-z0-9-]+\.)+[a-z]{2,}$/.test(v)) return v;
  return null;
}

/** Add to one list and remove from the other, so an entry is never in both. */
function addToList(listName, value) {
  var entry = normalizeListEntry(value);
  if (!entry) throw new Error('Enter an email address or a domain');
  var other = listName === 'blocklist' ? 'trusted' : 'blocklist';
  var list = readJson_(listName, []).filter(function (e) { return e !== entry; });
  list.unshift(entry);
  // Never drop an older entry to make room: a forgotten block or trust would be a silent change.
  if (list.length > LIST_MAX || utf8Length_(JSON.stringify(list)) > LIST_MAX_BYTES) {
    throw new Error('Your ' + (listName === 'blocklist' ? 'blocklist' : 'trusted list') + ' is full. Remove an entry first.');
  }
  writeJson_(listName, list);
  writeJson_(other, readJson_(other, []).filter(function (e) { return e !== entry; }));
  return entry;
}

function removeFromList(listName, entry) {
  writeJson_(listName, readJson_(listName, []).filter(function (e) { return e !== entry; }));
}

/** → {status: 'blocked'|'trusted'|null, entry} for a parsed From address. */
function matchLists(from, settings) {
  if (!from) return { status: null, entry: null };
  var reg = Parse.registrableDomain(from.domain);
  function match(list) {
    return list.filter(function (e) { return e === from.address || e === from.domain || e === reg; })[0];
  }
  var blocked = match(settings.blocklist);
  if (blocked) return { status: 'blocked', entry: blocked };
  var trusted = match(settings.trusted);
  if (trusted) return { status: 'trusted', entry: trusted };
  return { status: null, entry: null };
}

/**
 * Has this sender appeared in an earlier scanned message? Re-opening the same
 * message must not flip the answer, so we remember the first message id per sender.
 */
function wasSenderSeen(address, messageId) {
  if (!address) return null;
  var seen = readJson_('seen', {});
  return address in seen && seen[address] !== messageId;
}

function recordScan(email, result) {
  var address = email.from ? email.from.address : '';
  var seen = readJson_('seen', {});
  if (address && !(address in seen)) {
    seen[address] = email.messageId;
    writeJson_('seen', trimToBytes_(seen, SEEN_MAX_BYTES));
  }
  var history = readJson_('history', []).filter(function (h) { return h.id !== email.messageId; });
  history.unshift({ id: email.messageId, from: address, score: result.score, verdict: result.verdict, models: result.modelsEvaluated, at: Date.now() });
  writeJson_('history', history.slice(0, HISTORY_MAX));
}

/** Drops the oldest entries (insertion order) until the map's JSON fits in maxBytes of UTF-8. */
function trimToBytes_(map, maxBytes) {
  var keys = Object.keys(map);
  var bytes = utf8Length_(JSON.stringify(map));
  while (bytes > maxBytes && keys.length) {
    var k = keys.shift();
    bytes -= utf8Length_(JSON.stringify(k) + ':' + JSON.stringify(map[k])) + (keys.length ? 1 : 0); // + the comma
    delete map[k];
  }
  return map;
}

function utf8Length_(s) {
  var n = 0;
  for (var i = 0; i < s.length; i++) {
    var c = s.charCodeAt(i);
    var pair = c >= 0xd800 && c < 0xdc00 && (s.charCodeAt(i + 1) & 0xfc00) === 0xdc00;
    n += c < 0x80 ? 1 : c < 0x800 ? 2 : pair ? 4 : 3;
    if (pair) i++;
  }
  return n;
}

function getHistory() {
  return readJson_('history', []);
}

/** How many earlier scans from this sender's domain were not Safe. */
function priorFlagsForDomain(from, messageId) {
  if (!from) return 0;
  var reg = Parse.registrableDomain(from.domain);
  return getHistory().filter(function (h) {
    return h.id !== messageId && h.verdict !== 'SAFE' && h.from && Parse.registrableDomain(h.from.split('@')[1] || '') === reg;
  }).length;
}

if (typeof module !== 'undefined') {
  module.exports = { addToList: addToList, getSettings: getSettings, trimToBytes_: trimToBytes_, utf8Length_: utf8Length_, SEEN_MAX_BYTES: SEEN_MAX_BYTES };
}
