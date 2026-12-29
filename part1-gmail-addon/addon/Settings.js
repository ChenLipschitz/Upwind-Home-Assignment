/**
 * Per-user state in UserProperties (private to each user of the add-on):
 * blocklist / trusted list, sensitivity, scan history, senders seen before.
 * History stores no subjects or bodies.
 */
var LIST_MAX = 200;
var HISTORY_MAX = 20;
var SEEN_MAX = 300;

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
  writeJson_(listName, list.slice(0, LIST_MAX));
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
    var keys = Object.keys(seen);
    if (keys.length > SEEN_MAX) keys.slice(0, keys.length - SEEN_MAX).forEach(function (k) { delete seen[k]; });
    writeJson_('seen', seen);
  }
  var history = readJson_('history', []).filter(function (h) { return h.id !== email.messageId; });
  history.unshift({ id: email.messageId, from: address, score: result.score, verdict: result.verdict, models: result.modelsEvaluated, at: Date.now() });
  writeJson_('history', history.slice(0, HISTORY_MAX));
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
