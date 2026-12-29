/**
 * Bridge between the add-on card and the in-browser deep-scan page (scan.html).
 *
 * The card stores a short-lived scan payload in the *user* cache and opens the page with
 * only a random scan id in the URL. The page is this project's web app, deployed with
 * "Execute as: user accessing", so google.script.run calls below run as the same user
 * and see the same user cache. Another user can't read or write someone else's scan.
 */
var SCAN_TTL_SECONDS = 10 * 60;
var MODEL_SCORES_TTL_SECONDS = 6 * 60 * 60;
var SCAN_TEXT_MAX = 2000;
var SCAN_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

// Model files are served from MODEL_HOST (see README "Model hosting").
var MODEL_CONFIG = {
  url: { id: 'CrabInHoney/urlbert-tiny-v4-phishing-classifier', dtype: 'q8' },
  text: { id: 'onnx-community/bert-small-phishing-ONNX', dtype: 'q8' },
};

/** @return the overlay URL for this email, or null if the web app isn't configured. */
function createScanSession(email) {
  var base = PropertiesService.getScriptProperties().getProperty('SCAN_WEB_APP_URL');
  if (!base) return null;
  var id = Utilities.getUuid().toLowerCase();
  var payload = {
    messageId: email.messageId,
    urls: Features.scanUrls(email.links, 20),
    text: ((email.subject || '') + '\n\n' + (email.bodyText || '')).slice(0, SCAN_TEXT_MAX),
  };
  CacheService.getUserCache().put('scan:' + id, JSON.stringify(payload), SCAN_TTL_SECONDS);
  return base + '?scan=' + id;
}

function doGet() {
  return HtmlService.createHtmlOutputFromFile('scan')
    .setTitle('Deep scan · Malicious Email Scorer')
    .addMetaTag('viewport', 'width=device-width, initial-scale=1');
}

function loadScan_(scanId) {
  if (!SCAN_ID_RE.test(String(scanId))) throw new Error('Invalid scan id');
  var raw = CacheService.getUserCache().get('scan:' + scanId);
  if (!raw) throw new Error('This scan link expired. Close this window and open the email again.');
  return JSON.parse(raw);
}

/** Called from scan.html. Returns only what the models need. */
function getScanPayload(scanId) {
  var p = loadScan_(scanId);
  var props = PropertiesService.getScriptProperties();
  return {
    urls: p.urls,
    text: p.text,
    models: {
      host: props.getProperty('MODEL_HOST'),
      pathTemplate: props.getProperty('MODEL_PATH_TEMPLATE') || '{model}/',
      url: MODEL_CONFIG.url,
      text: MODEL_CONFIG.text,
    },
  };
}

/**
 * Called from scan.html with {urls: [p per payload url], text: p}. The values come from
 * the user's own browser, so we validate their shape. A user who tampers with them can
 * only change their own score.
 */
function saveModelScores(scanId, scores) {
  var p = loadScan_(scanId);
  var isProb = function (x) { return typeof x === 'number' && isFinite(x) && x >= 0 && x <= 1; };
  if (!scores || !Array.isArray(scores.urls) || scores.urls.length !== p.urls.length ||
      !scores.urls.every(isProb) || !isProb(scores.text)) {
    throw new Error('Invalid model scores');
  }
  var stored = {
    urls: p.urls.map(function (u, i) { return { url: u, p: scores.urls[i] }; }),
    text: scores.text,
    at: Date.now(),
  };
  var cache = CacheService.getUserCache();
  cache.put('ml:' + p.messageId, JSON.stringify(stored), MODEL_SCORES_TTL_SECONDS);
  cache.remove('scan:' + scanId); // one-time use
  return true;
}

function getModelScores(messageId) {
  var raw = CacheService.getUserCache().get('ml:' + messageId);
  return raw ? JSON.parse(raw) : null;
}
