/**
 * External lookups: Google Safe Browsing v4, URLhaus, RDAP domain age, ML model service.
 *
 * Rules for this file:
 *  - We never request a URL from the email itself; we only send it to reputation APIs.
 *  - Every source is optional: a missing key or a failure means "not evaluated".
 *  - All requests for one email go out in parallel (UrlFetchApp.fetchAll). fetchAll throws
 *    for the whole batch if one request hits a network error, so on failure the core
 *    signals (models, Safe Browsing) are fetched again on their own.
 *  - Results are cached per URL/domain so re-opening an email costs no quota.
 */

// RDAP servers by TLD, snapshot of https://data.iana.org/rdap/dns.json (2026-12).
// Must stay in sync with urlFetchWhitelist in appsscript.json (test/intel.test.js checks it).
// Other TLDs → not evaluated.
var RDAP_SERVERS = {
  com: 'https://rdap.verisign.com/com/v1/',
  net: 'https://rdap.verisign.com/net/v1/',
  cc: 'https://tld-rdap.verisign.com/cc/v1/',
  org: 'https://rdap.publicinterestregistry.org/rdap/',
  info: 'https://rdap.identitydigital.services/rdap/',
  live: 'https://rdap.identitydigital.services/rdap/',
  support: 'https://rdap.identitydigital.services/rdap/',
  pro: 'https://rdap.identitydigital.services/rdap/',
  ai: 'https://rdap.identitydigital.services/rdap/',
  xyz: 'https://rdap.centralnic.com/xyz/',
  icu: 'https://rdap.centralnic.com/icu/',
  top: 'https://rdap.zdnsgtld.com/top/',
  app: 'https://pubapi.registry.google/rdap/',
  dev: 'https://pubapi.registry.google/rdap/',
  online: 'https://rdap.radix.host/rdap/',
  site: 'https://rdap.radix.host/rdap/',
  store: 'https://rdap.radix.host/rdap/',
  shop: 'https://rdap.gmoregistry.net/rdap/',
  click: 'https://rdap.registry.click/rdap/',
  uk: 'https://rdap.nominet.uk/uk/',
  fr: 'https://rdap.nic.fr/',
  nl: 'https://rdap.sidn.nl/',
};

var INTEL_MAX_URLS = 20;
var INTEL_MAX_DOMAINS = 5;
var INTEL_CACHE_SECONDS = 6 * 60 * 60;
// A Gmail add-on card must be built within 30 s. Retry the core signals only if the failed
// batch failed fast (a DNS or connection error), not after a timeout that used up the time.
var RETRY_IF_FAILED_WITHIN_MS = 8000;

/**
 * All external lookups for one email, in a single parallel UrlFetchApp.fetchAll batch:
 * reputation (Safe Browsing, URLhaus), domain age (RDAP) and the ML model service.
 * @return {{reputation: {checked, hits}, domainAges: {checked, ages}, models: object|null}}
 */
function lookupSignals(email) {
  var urls = Features.scanUrls(email.links, INTEL_MAX_URLS);
  var domains = domainsForAgeCheck(email).slice(0, INTEL_MAX_DOMAINS);
  var scriptCache = CacheService.getScriptCache();

  var jobs = [];
  var sbKey = getConfig('SAFE_BROWSING_API_KEY');
  if (sbKey && urls.length) jobs.push(safeBrowsingJob_(urls, sbKey));
  var uhKey = getConfig('URLHAUS_AUTH_KEY');
  if (uhKey) urls.forEach(function (u) { jobs.push(urlhausJob_(u, uhKey)); });
  domains.forEach(function (d) {
    var job = rdapJob_(d);
    if (job) jobs.push(job);
  });
  jobs.forEach(function (j) { j.cache = scriptCache; });
  var models = modelJob_(email, urls);
  if (models) jobs.push(models);

  // Serve from cache where we can; only fetch the rest.
  var cached = {};
  [scriptCache, CacheService.getUserCache()].forEach(function (cache) {
    var keys = jobs.filter(function (j) { return j.cache === cache; }).map(function (j) { return j.cacheKey; });
    if (keys.length) Object.assign(cached, cache.getAll(keys));
  });
  var pending = jobs.filter(function (j) { return !(j.cacheKey in cached); });
  var started = Date.now();
  var responses = fetchAll_(pending);
  if (!responses) {
    // One unreachable best-effort source (an RDAP server, URLhaus) must not cost the email
    // its models and Safe Browsing: retry just those, if there is time left.
    var core = pending.filter(function (j) { return j.core; });
    var retry = core.length && core.length < pending.length && Date.now() - started < RETRY_IF_FAILED_WITHIN_MS;
    var coreResponses = retry ? fetchAll_(core) : null;
    responses = pending.map(function (j) { return coreResponses && j.core ? coreResponses[core.indexOf(j)] : undefined; });
  }
  var fresh = {};
  pending.forEach(function (j, i) {
    var r = responses[i];
    if (!r) return;
    var parsed;
    try {
      parsed = j.parse(r.getResponseCode(), r.getContentText());
    } catch (err) {
      parsed = undefined;
    }
    if (parsed !== undefined) {
      fresh[j.cacheKey] = JSON.stringify(parsed);
      j.cache.put(j.cacheKey, fresh[j.cacheKey], j.ttl || INTEL_CACHE_SECONDS);
    }
  });

  var out = { reputation: { checked: false, hits: [] }, domainAges: { checked: false, ages: {} }, models: null };
  jobs.forEach(function (job) {
    var raw = job.cacheKey in cached ? cached[job.cacheKey] : fresh[job.cacheKey];
    if (raw === undefined) return;
    var r = JSON.parse(raw);
    if (job.kind === 'reputation') {
      out.reputation.checked = true;
      out.reputation.hits = out.reputation.hits.concat(r);
    } else if (job.kind === 'age') {
      out.domainAges.checked = true;
      out.domainAges.ages[job.domain] = r;
    } else {
      out.models = r;
    }
  });
  return out;
}

/** UrlFetchApp.fetchAll for the given jobs → responses, or null if the batch failed. */
function fetchAll_(jobs) {
  if (!jobs.length) return [];
  try {
    return UrlFetchApp.fetchAll(jobs.map(function (j) { return j.request; }));
  } catch (err) {
    console.warn('External lookups failed: ' + err); // e.g. a timeout, or a host not in urlFetchWhitelist
    return null;
  }
}

/**
 * The ML model service (../model-service): URL model per link + text model on
 * subject and body. Results are cached per message in the user's own cache.
 * Auth: the user's own Google ID token, so the service can tell users apart and revoke one.
 * MODEL_SERVICE_KEY (the older shared key) is sent too only while it is still configured.
 */
var MODEL_TEXT_MAX = 2000;
function modelJob_(email, urls) {
  var base = getConfig('MODEL_SERVICE_URL');
  var key = getConfig('MODEL_SERVICE_KEY');
  var idToken = identityToken_();
  if (!base || (!key && !idToken)) return null;
  var headers = {};
  if (idToken) headers.Authorization = 'Bearer ' + idToken;
  if (key) headers['X-Service-Key'] = key;
  var isProb = function (x) { return typeof x === 'number' && isFinite(x) && x >= 0 && x <= 1; };
  return {
    kind: 'models',
    core: true,
    cache: CacheService.getUserCache(),
    cacheKey: 'ml:' + email.messageId,
    request: {
      url: base.replace(/\/$/, '') + '/score',
      method: 'post',
      contentType: 'application/json',
      headers: headers,
      muteHttpExceptions: true,
      payload: JSON.stringify({
        urls: urls,
        text: ((email.subject || '') + '\n\n' + (email.bodyText || '')).slice(0, MODEL_TEXT_MAX),
      }),
    },
    parse: function (code, body) {
      if (code !== 200) return undefined;
      var r = JSON.parse(body);
      if (!Array.isArray(r.urls) || r.urls.length !== urls.length || !r.urls.every(isProb) || !isProb(r.text)) return undefined;
      return { urls: urls.map(function (u, i) { return { url: u, p: r.urls[i] }; }), text: r.text };
    },
  };
}

/** The user's OpenID Connect ID token (needs the openid scope), or null. */
function identityToken_() {
  try {
    return ScriptApp.getIdentityToken() || null;
  } catch (err) {
    return null;
  }
}

function safeBrowsingJob_(urls, key) {
  var sorted = urls.slice().sort();
  return {
    kind: 'reputation',
    core: true,
    cacheKey: 'sb:' + digest_(sorted.join('\n')),
    request: {
      // Key in a header, not the query string, so it can't leak through URL-bearing errors or logs.
      url: 'https://safebrowsing.googleapis.com/v4/threatMatches:find',
      method: 'post',
      contentType: 'application/json',
      headers: { 'X-Goog-Api-Key': key },
      muteHttpExceptions: true,
      payload: JSON.stringify({
        client: { clientId: 'upwind-email-scorer', clientVersion: '1.0' },
        threatInfo: {
          threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
          platformTypes: ['ANY_PLATFORM'],
          threatEntryTypes: ['URL'],
          threatEntries: sorted.map(function (u) { return { url: u }; }),
        },
      }),
    },
    parse: function (code, body) {
      if (code !== 200) return undefined;
      return (JSON.parse(body).matches || []).map(function (m) {
        return { url: m.threat.url, source: 'Google Safe Browsing', threat: m.threatType };
      });
    },
  };
}

function urlhausJob_(url, key) {
  return {
    kind: 'reputation',
    cacheKey: 'uh:' + digest_(url),
    request: {
      url: 'https://urlhaus-api.abuse.ch/v1/url/',
      method: 'post',
      headers: { 'Auth-Key': key },
      payload: { url: url },
      muteHttpExceptions: true,
    },
    parse: function (code, body) {
      if (code !== 200) return undefined;
      var r = JSON.parse(body);
      if (r.query_status === 'ok') return [{ url: url, source: 'URLhaus', threat: r.threat || 'malware_download' }];
      if (r.query_status === 'no_results') return [];
      return undefined;
    },
  };
}

function rdapJob_(domain) {
  var server = RDAP_SERVERS[domain.split('.').pop()];
  if (!server) return null;
  return {
    kind: 'age',
    domain: domain,
    cacheKey: 'rdap:' + domain,
    request: {
      url: server + 'domain/' + encodeURIComponent(domain),
      headers: { Accept: 'application/rdap+json' },
      muteHttpExceptions: true,
    },
    parse: function (code, body) {
      if (code === 404) return null; // not registered / unknown: no age signal
      if (code !== 200) return undefined;
      var events = JSON.parse(body).events || [];
      var reg = events.filter(function (e) { return e.eventAction === 'registration'; })[0];
      if (!reg) return null;
      return Math.floor((Date.now() - new Date(reg.eventDate).getTime()) / 86400000);
    },
  };
}

function digest_(s) {
  return Utilities.base64EncodeWebSafe(Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, s)).slice(0, 32);
}
