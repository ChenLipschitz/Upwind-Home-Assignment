/**
 * External threat intelligence: Google Safe Browsing v4, URLhaus, RDAP domain age.
 *
 * Rules for this file:
 *  - We never request a URL from the email itself; we only send it to reputation APIs.
 *  - Every source is optional: a missing key or a failure means "not evaluated".
 *  - All requests for one email go out in parallel (UrlFetchApp.fetchAll).
 *  - Results are cached per URL/domain so re-opening an email costs no quota.
 */

// RDAP servers by TLD, snapshot of https://data.iana.org/rdap/dns.json (2026-12).
// Must stay in sync with urlFetchWhitelist in appsscript.json. Other TLDs → not evaluated.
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

/** @return {{reputation: {checked, hits}, domainAges: {checked, ages}}} */
function lookupIntel(urls, domains) {
  urls = urls.slice(0, INTEL_MAX_URLS);
  domains = domains.slice(0, INTEL_MAX_DOMAINS);
  var props = PropertiesService.getScriptProperties();
  var cache = CacheService.getScriptCache();

  var jobs = [];
  var sbKey = props.getProperty('SAFE_BROWSING_API_KEY');
  if (sbKey && urls.length) jobs.push(safeBrowsingJob_(urls, sbKey));
  var uhKey = props.getProperty('URLHAUS_AUTH_KEY');
  if (uhKey) urls.forEach(function (u) { jobs.push(urlhausJob_(u, uhKey)); });
  domains.forEach(function (d) {
    var job = rdapJob_(d);
    if (job) jobs.push(job);
  });

  // Serve from cache where we can; only fetch the rest.
  var keys = jobs.map(function (j) { return j.cacheKey; });
  var cached = keys.length ? cache.getAll(keys) : {};
  var pending = jobs.filter(function (j) { return !(j.cacheKey in cached); });
  var responses = [];
  try {
    responses = pending.length ? UrlFetchApp.fetchAll(pending.map(function (j) { return j.request; })) : [];
  } catch (err) {
    console.warn('Intel fetch failed: ' + err); // e.g. host not in urlFetchWhitelist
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
    if (parsed !== undefined) fresh[j.cacheKey] = JSON.stringify(parsed);
  });
  if (Object.keys(fresh).length) cache.putAll(fresh, INTEL_CACHE_SECONDS);

  function result(job) {
    var raw = job.cacheKey in cached ? cached[job.cacheKey] : fresh[job.cacheKey];
    return raw === undefined ? undefined : JSON.parse(raw);
  }

  var reputation = { checked: false, hits: [] };
  var ages = { checked: false, ages: {} };
  jobs.forEach(function (job) {
    var r = result(job);
    if (r === undefined) return;
    if (job.kind === 'reputation') {
      reputation.checked = true;
      reputation.hits = reputation.hits.concat(r);
    } else {
      ages.checked = true;
      ages.ages[job.domain] = r;
    }
  });
  return { reputation: reputation, domainAges: ages };
}

function safeBrowsingJob_(urls, key) {
  var sorted = urls.slice().sort();
  return {
    kind: 'reputation',
    cacheKey: 'sb:' + digest_(sorted.join('\n')),
    request: {
      url: 'https://safebrowsing.googleapis.com/v4/threatMatches:find?key=' + encodeURIComponent(key),
      method: 'post',
      contentType: 'application/json',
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
