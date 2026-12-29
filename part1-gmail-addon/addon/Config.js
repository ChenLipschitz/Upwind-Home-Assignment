/**
 * Deployment settings. A Script Property with the same name overrides these. Secrets
 * (MODEL_SERVICE_KEY, SAFE_BROWSING_API_KEY, URLHAUS_AUTH_KEY) live in Script Properties
 * or in the gitignored Secrets.js (see Secrets.example.js), never in this file.
 */
var CONFIG_DEFAULTS = {
  // The model service (../model-service), deployed as a Hugging Face Space.
  MODEL_SERVICE_URL: 'https://email-scorer-models-1006058827877.us-central1.run.app',
};

function getConfig(name) {
  var fromProps = PropertiesService.getScriptProperties().getProperty(name);
  if (fromProps) return fromProps;
  if (typeof SECRETS !== 'undefined' && SECRETS[name]) return SECRETS[name];
  return CONFIG_DEFAULTS[name] || null;
}
