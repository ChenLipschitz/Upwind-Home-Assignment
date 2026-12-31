/**
 * Deployment settings. A Script Property with the same name overrides these. Secrets
 * (MODEL_SERVICE_KEY, SAFE_BROWSING_API_KEY, URLHAUS_AUTH_KEY) live in Script Properties
 * or in the gitignored Secrets.js (see Secrets.example.js), never in this file.
 */
var CONFIG_DEFAULTS = {
  // The model service (../model-service), deployed on Cloud Run.
  MODEL_SERVICE_URL: 'https://email-scorer-models-1006058827877.us-central1.run.app',
};

function getConfig(name) {
  var fromProps = PropertiesService.getScriptProperties().getProperty(name);
  if (fromProps) return fromProps;
  if (typeof SECRETS !== 'undefined' && SECRETS[name]) return SECRETS[name];
  return CONFIG_DEFAULTS[name] || null;
}

/**
 * Setup helper, run once from the Apps Script editor: logs the "aud" of your ID token. Set it on
 * the model service as ID_TOKEN_AUDIENCES (see README). Logs no token, only these claims.
 */
function showIdentityTokenAudience() {
  var token = ScriptApp.getIdentityToken();
  if (!token) throw new Error('No ID token: the manifest needs the openid scope');
  var claims = JSON.parse(Utilities.newBlob(Utilities.base64DecodeWebSafe(token.split('.')[1])).getDataAsString());
  console.log('ID_TOKEN_AUDIENCES=' + claims.aud + '  (token for ' + claims.email + ')');
}
