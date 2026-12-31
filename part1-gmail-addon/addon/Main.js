/**
 * Add-on entry points: triggers and card actions (see appsscript.json).
 */

function onGmailMessageOpen(e) {
  return [buildAnalysisCard(analyzeMessage_(e))];
}

function onHomepage() {
  return [buildHomeCard()];
}

/** The full pipeline for the currently open message. */
function analyzeMessage_(e) {
  GmailApp.setCurrentMessageAccessToken(e.gmail.accessToken);
  var email = extractEmail(GmailApp.getMessageById(e.gmail.messageId));
  var settings = getSettings();

  var ctx = { senderSeenBefore: wasSenderSeen(email.from && email.from.address, email.messageId) };
  var signals = lookupSignals(email);
  var features = {};
  [Features.ruleFeatures(email, ctx), Features.intelFeatures(signals), Features.modelFeatures(signals.models, email)]
    .forEach(function (group) { Object.keys(group).forEach(function (k) { features[k] = group[k]; }); });

  var list = matchLists(email.from, settings);
  var result = Scoring.scoreEmail(features, {
    listStatus: list.status,
    listEntry: list.entry,
    senderVerified: !!email.auth && email.auth.dmarc === 'pass',
    sensitivity: settings.sensitivity,
  });
  try {
    recordScan(email, result);
  } catch (err) {
    console.warn('Could not record the scan: ' + err); // bookkeeping must never block a verdict
  }
  return {
    email: email,
    result: result,
    list: list,
    priorFlags: priorFlagsForDomain(email.from, email.messageId),
  };
}

function hasMessage_(e) {
  return e && e.gmail && e.gmail.messageId;
}

/**
 * Re-render the card the action came from: the analysis card for the open message,
 * or the settings card (buttons there pass origin=settings).
 */
function refreshedCard_(e, message) {
  var card = e.parameters && e.parameters.origin === 'settings' || !hasMessage_(e)
    ? buildSettingsCard(getSettings())
    : buildAnalysisCard(analyzeMessage_(e));
  var response = CardService.newActionResponseBuilder().setNavigation(CardService.newNavigation().updateCard(card));
  if (message) response.setNotification(notify_(message));
  return response.build();
}

function onAddToList(e) {
  var list = e.parameters.list === 'blocklist' ? 'blocklist' : 'trusted';
  var raw = e.parameters.entry || (e.formInput && e.formInput.entry);
  var entry;
  try {
    entry = addToList(list, raw);
  } catch (err) {
    return CardService.newActionResponseBuilder().setNotification(notify_(err.message)).build();
  }
  return refreshedCard_(e, 'Added ' + entry + ' to your ' + (list === 'blocklist' ? 'blocklist' : 'trusted list'));
}

function onRemoveFromList(e) {
  var list = e.parameters.list === 'blocklist' ? 'blocklist' : 'trusted';
  removeFromList(list, e.parameters.entry);
  return refreshedCard_(e, 'Removed ' + e.parameters.entry);
}

function onSaveSensitivity(e) {
  setSensitivity(e.formInput.sensitivity);
  return CardService.newActionResponseBuilder().setNotification(notify_('Sensitivity set to ' + e.formInput.sensitivity)).build();
}

function onShowDetails(e) {
  return pushCard_(buildDetailsCard(analyzeMessage_(e)));
}

function onShowHistory() {
  return pushCard_(buildHistoryCard(getHistory()));
}

function onShowSettings() {
  return pushCard_(buildSettingsCard(getSettings()));
}

function pushCard_(card) {
  return CardService.newActionResponseBuilder().setNavigation(CardService.newNavigation().pushCard(card)).build();
}
