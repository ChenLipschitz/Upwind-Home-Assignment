/**
 * CardService UI. Card text widgets render a subset of HTML (<b>, <a>, <font>), so every
 * string that can come from the email is escaped: otherwise an attacker could inject
 * links or fake formatting into our own verdict card.
 */
var VERDICT_STYLE = {
  MALICIOUS: { icon: '🔴', title: 'Malicious', color: '#d93025' },
  SUSPICIOUS: { icon: '🟠', title: 'Suspicious', color: '#e37400' },
  SAFE: { icon: '🟢', title: 'Looks safe', color: '#188038' },
};

function esc_(s, max) {
  s = String(s === undefined || s === null ? '' : s);
  if (max && s.length > max) s = s.slice(0, max - 1) + '…';
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function action_(fn, params) {
  var a = CardService.newAction().setFunctionName(fn);
  return params ? a.setParameters(params) : a;
}

function button_(text, fn, params) {
  return CardService.newTextButton().setText(text).setOnClickAction(action_(fn, params));
}

function buildAnalysisCard(a) {
  var r = a.result;
  var style = VERDICT_STYLE[r.verdict];
  var stage = r.stage === 'deep'
    ? 'Deep scan · rules + threat intel + on-device models'
    : 'Instant scan · rules + threat intel';
  var card = CardService.newCardBuilder().setName('analysis').setHeader(
    CardService.newCardHeader().setTitle(style.icon + ' ' + style.title + ' — ' + r.score + '/100').setSubtitle(stage)
  );

  var from = a.email.from;
  var summary = CardService.newCardSection();
  summary.addWidget(CardService.newDecoratedText().setTopLabel('From')
    .setText(esc_(from ? (from.name ? from.name + ' <' + from.address + '>' : from.address) : 'unknown', 120)).setWrapText(true));
  r.overrides.forEach(function (o) {
    summary.addWidget(CardService.newTextParagraph().setText('<b>' + esc_(o) + '</b>'));
  });
  if (a.priorFlags > 0) {
    summary.addWidget(CardService.newTextParagraph().setText(
      'ℹ️ You had ' + a.priorFlags + ' earlier non-safe email(s) from this domain.'));
  }
  card.addSection(summary);

  var why = CardService.newCardSection().setHeader('Why');
  if (!r.reasons.length) {
    why.addWidget(CardService.newTextParagraph().setText('No warning signs found in the signals that were checked.'));
  }
  r.reasons.forEach(function (c) {
    why.addWidget(CardService.newDecoratedText().setTopLabel(esc_(c.group + ' · ' + c.label))
      .setText(esc_(c.evidence, 300)).setWrapText(true));
  });
  card.addSection(why);

  if (r.reassurances.length) {
    var good = CardService.newCardSection().setHeader('Reassuring');
    r.reassurances.forEach(function (c) {
      good.addWidget(CardService.newDecoratedText().setTopLabel(esc_(c.label)).setText(esc_(c.evidence, 300)).setWrapText(true));
    });
    card.addSection(good);
  }

  var scan = CardService.newCardSection();
  if (a.scanUrl) {
    scan.addWidget(CardService.newTextParagraph().setText(r.stage === 'deep'
      ? 'On-device models already ran for this email.'
      : 'Run two small ML models <b>in your browser</b> on this email\'s links and wording. The email text is not sent to any server.'));
    scan.addWidget(CardService.newButtonSet()
      .addButton(CardService.newTextButton().setText(r.stage === 'deep' ? 'Re-run deep scan' : 'Deep scan on this device')
        .setTextButtonStyle(CardService.TextButtonStyle.FILLED)
        .setOpenLink(CardService.newOpenLink().setUrl(a.scanUrl)
          .setOpenAs(CardService.OpenAs.OVERLAY).setOnClose(CardService.OnClose.RELOAD)))
      .addButton(button_('Refresh score', 'onRefresh')));
  } else {
    scan.addWidget(CardService.newTextParagraph().setText('Deep scan is not configured (SCAN_WEB_APP_URL).'));
  }
  card.addSection(scan);

  var actions = CardService.newCardSection().setHeader('Your controls');
  if (from) {
    var set = CardService.newButtonSet();
    if (a.list.status !== 'blocked') set.addButton(button_('Block sender', 'onAddToList', { list: 'blocklist', entry: from.address }));
    if (a.list.status !== 'trusted') set.addButton(button_('Trust sender', 'onAddToList', { list: 'trusted', entry: from.address }));
    if (a.list.status) set.addButton(button_('Remove ' + (a.list.status === 'blocked' ? 'block' : 'trust'), 'onRemoveFromList',
      { list: a.list.status === 'blocked' ? 'blocklist' : 'trusted', entry: a.list.entry }));
    actions.addWidget(set);
  }
  actions.addWidget(CardService.newButtonSet()
    .addButton(button_('All signals', 'onShowDetails'))
    .addButton(button_('History', 'onShowHistory'))
    .addButton(button_('Settings', 'onShowSettings')));
  card.addSection(actions);
  return card.build();
}

function buildDetailsCard(a) {
  var r = a.result;
  var card = CardService.newCardBuilder().setName('details').setHeader(
    CardService.newCardHeader().setTitle('All signals').setSubtitle('score = 100 · σ(' + Scoring.BIAS + ' + Σ weight × value)'));

  var groups = {};
  r.contributions.forEach(function (c) { (groups[c.group] = groups[c.group] || []).push(c); });
  Object.keys(groups).forEach(function (g) {
    var s = CardService.newCardSection().setHeader(g).setCollapsible(groups[g].length > 3).setNumUncollapsibleWidgets(3);
    groups[g].forEach(function (c) {
      var mark = c.contribution > 0 ? '⚠️ ' : c.contribution < 0 ? '✅ ' : '· ';
      s.addWidget(CardService.newDecoratedText().setTopLabel(esc_(mark + c.label))
        .setText(esc_(c.evidence || 'No issue found', 300))
        .setBottomLabel('value ' + c.value.toFixed(2) + ' × weight ' + c.weight + ' = ' + c.contribution).setWrapText(true));
    });
    card.addSection(s);
  });

  if (r.notEvaluated.length) {
    var ne = CardService.newCardSection().setHeader('Not evaluated (counted as 0, not as "passed")');
    r.notEvaluated.forEach(function (n) {
      ne.addWidget(CardService.newDecoratedText().setTopLabel(esc_(n.label)).setText(esc_(n.evidence || 'No data available')).setWrapText(true));
    });
    card.addSection(ne);
  }
  card.addSection(CardService.newCardSection().addWidget(CardService.newTextParagraph().setText(
    'z = ' + r.z + ' → score ' + r.score + (r.overrides.length ? ' (after overrides)' : ''))));
  return card.build();
}

function buildHistoryCard(history) {
  var card = CardService.newCardBuilder().setName('history').setHeader(
    CardService.newCardHeader().setTitle('Scan history').setSubtitle('Last ' + history.length + ' scanned emails'));
  var s = CardService.newCardSection();
  if (!history.length) s.addWidget(CardService.newTextParagraph().setText('No emails scanned yet.'));
  history.forEach(function (h) {
    var style = VERDICT_STYLE[h.verdict] || VERDICT_STYLE.SAFE;
    s.addWidget(CardService.newDecoratedText()
      .setTopLabel(Utilities.formatDate(new Date(h.at), Session.getScriptTimeZone(), 'yyyy-MM-dd HH:mm') + ' · ' + h.stage)
      .setText(style.icon + ' ' + h.score + ' — ' + esc_(h.from, 80)).setWrapText(true));
  });
  card.addSection(s);
  return card.build();
}

function buildSettingsCard(settings) {
  var card = CardService.newCardBuilder().setName('settings').setHeader(CardService.newCardHeader().setTitle('Settings'));

  var sens = CardService.newSelectionInput().setType(CardService.SelectionInputType.DROPDOWN)
    .setTitle('Sensitivity').setFieldName('sensitivity');
  [['low', 'Low — fewer warnings (Suspicious ≥ 40)'], ['normal', 'Normal (Suspicious ≥ 30)'], ['high', 'High — more warnings (Suspicious ≥ 20)']]
    .forEach(function (o) { sens.addItem(o[1], o[0], settings.sensitivity === o[0]); });
  card.addSection(CardService.newCardSection().addWidget(sens).addWidget(button_('Save sensitivity', 'onSaveSensitivity')));

  var add = CardService.newCardSection().setHeader('Add a sender or domain')
    .addWidget(CardService.newTextInput().setFieldName('entry').setTitle('user@example.com or example.com'))
    .addWidget(CardService.newButtonSet()
      .addButton(button_('Add to blocklist', 'onAddToList', { list: 'blocklist', origin: 'settings' }))
      .addButton(button_('Add to trusted', 'onAddToList', { list: 'trusted', origin: 'settings' })));
  card.addSection(add);

  [['blocklist', 'Blocklist (score = 100)'], ['trusted', 'Trusted (score capped at 20)']].forEach(function (l) {
    var s = CardService.newCardSection().setHeader(l[1]);
    var entries = settings[l[0]];
    if (!entries.length) s.addWidget(CardService.newTextParagraph().setText('Empty'));
    entries.forEach(function (entry) {
      s.addWidget(CardService.newDecoratedText().setText(esc_(entry))
        .setButton(button_('Remove', 'onRemoveFromList', { list: l[0], entry: entry, origin: 'settings' })));
    });
    card.addSection(s);
  });
  return card.build();
}

function buildHomeCard() {
  return CardService.newCardBuilder().setName('home')
    .setHeader(CardService.newCardHeader().setTitle('Malicious Email Scorer'))
    .addSection(CardService.newCardSection().addWidget(CardService.newTextParagraph().setText(
      'Open an email to see its maliciousness score, the signals behind it, and controls to block or trust the sender.')))
    .addSection(CardService.newCardSection().addWidget(CardService.newButtonSet()
      .addButton(button_('History', 'onShowHistory'))
      .addButton(button_('Settings', 'onShowSettings'))))
    .build();
}

function notify_(text) {
  return CardService.newNotification().setText(text);
}
