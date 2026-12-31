/**
 * Scoring engine: feature vector → score, verdict and explanation.
 *
 *   z     = BIAS + Σ wᵢ·fᵢ
 *   score = round(100 · sigmoid(z))
 *
 * This is the shape of a logistic-regression model, so weights fitted on labeled data
 * could replace these hand-set ones without changing any code.
 *
 * Weight tiers (see docs/DESIGN.md §4):
 *   2.5  near-conclusive on its own → alone it reaches "Suspicious" (score ≥ 30)
 *   2.0  strong but sometimes legitimate, or uncalibrated models → needs corroboration
 *   ≤1.5 common in legitimate mail → only matters together with other signals
 *   < 0  reassuring evidence
 * Pure functions, unit-tested in Node.
 */
var Scoring = (function () {
  var BIAS = -3;

  var FEATURES = {
    spf_fail: { w: 1.5, group: 'Authentication', label: 'SPF (sending server authorized)' },
    dkim_fail: { w: 1.5, group: 'Authentication', label: 'DKIM (cryptographic signature)' },
    dmarc_fail: { w: 2.0, group: 'Authentication', label: 'DMARC (From domain verified)' },
    sender_authenticated: { w: -1.0, group: 'Authentication', label: 'Verified organizational sender' },
    reply_to_mismatch: { w: 1.2, group: 'Sender identity', label: 'Reply-To differs from sender' },
    return_path_mismatch: { w: 0.6, group: 'Sender identity', label: 'Bounce address differs from sender' },
    display_name_impersonation: { w: 1.5, group: 'Sender identity', label: 'Display-name impersonation' },
    lookalike_sender: { w: 2.5, group: 'Sender identity', label: 'Look-alike sender domain' },
    unknown_sender: { w: 0.5, group: 'Sender identity', label: 'First-time sender' },
    link_text_mismatch: { w: 1.5, group: 'Links', label: 'Link text vs. real destination' },
    suspicious_url: { w: 1.0, group: 'Links', label: 'Suspicious URL structure' },
    url_model: { w: 2.0, group: 'Links', label: 'URL model (url-phishing-classifier)' },
    new_domain: { w: 1.5, group: 'Links', label: 'Newly registered domain' },
    threat_intel: { w: 3.0, group: 'Links', label: 'Threat-intel blocklists' },
    pressure_language: { w: 0.8, group: 'Content', label: 'Pressure / credential language' },
    text_model: { w: 2.0, group: 'Content', label: 'Text model (bert-small)' },
    html_form: { w: 1.0, group: 'Content', label: 'Embedded form' },
    dangerous_attachment: { w: 2.5, group: 'Attachments', label: 'Dangerous attachment' },
  };

  var BANDS = {
    low: { suspicious: 40, malicious: 70 },
    normal: { suspicious: 30, malicious: 60 },
    high: { suspicious: 20, malicious: 50 },
  };

  var MAX_REASONS = 5;
  var MIN_CONTRIBUTION = 0.25; // below this a signal is noise, not a "reason"

  function sigmoid(z) {
    return 1 / (1 + Math.exp(-z));
  }

  function verdictFor(score, sensitivity) {
    var b = BANDS[sensitivity] || BANDS.normal;
    if (score >= b.malicious) return 'MALICIOUS';
    if (score >= b.suspicious) return 'SUSPICIOUS';
    return 'SAFE';
  }

  /**
   * @param features { id: {value: 0..1 | null, evidence} }
   * @param opts { listStatus: 'blocked'|'trusted'|null, listEntry, senderVerified (DMARC pass), sensitivity }
   */
  function scoreEmail(features, opts) {
    opts = opts || {};
    var z = BIAS;
    var contributions = [];
    var notEvaluated = [];

    Object.keys(FEATURES).forEach(function (id) {
      var def = FEATURES[id];
      var f = features[id];
      if (!f || f.value === null || f.value === undefined) {
        notEvaluated.push({ id: id, label: def.label, evidence: f ? f.evidence : '' });
        return;
      }
      var value = Math.max(0, Math.min(1, Number(f.value) || 0));
      var c = def.w * value;
      z += c;
      contributions.push({
        id: id, label: def.label, group: def.group, weight: def.w, value: value,
        contribution: Math.round(c * 100) / 100, evidence: f.evidence,
      });
    });

    var score = Math.round(100 * sigmoid(z));
    var overrides = [];
    if (opts.listStatus === 'blocked') {
      score = 100;
      overrides.push('Set to 100: ' + (opts.listEntry || 'this sender') + ' is on your blocklist');
    } else if (opts.listStatus === 'trusted' && !opts.senderVerified) {
      // The trusted list matches the From header, which anyone can forge. Trust it only
      // when DMARC proves the email really comes from that domain.
      overrides.push('Not capped: ' + (opts.listEntry || 'this sender') +
        ' is on your trusted list, but DMARC did not verify that this email comes from it');
    } else if (opts.listStatus === 'trusted' && score > 20) {
      score = 20;
      overrides.push('Capped at 20: ' + (opts.listEntry || 'this sender') + ' is on your trusted list');
    }
    // Last, so no list entry can hide a known-malicious link.
    var intel = features.threat_intel;
    if (intel && intel.value === 1 && score < 90) {
      score = 90;
      overrides.push('Raised to 90: a link is on a threat-intelligence blocklist');
    }

    contributions.sort(function (a, b) { return Math.abs(b.contribution) - Math.abs(a.contribution); });
    var reasons = contributions.filter(function (c) { return c.contribution >= MIN_CONTRIBUTION; }).slice(0, MAX_REASONS);
    var reassurances = contributions.filter(function (c) { return c.contribution < 0; });
    var modelsRan = ['url_model', 'text_model'].some(function (id) {
      return features[id] && features[id].value !== null && features[id].value !== undefined;
    });

    return {
      score: score,
      verdict: verdictFor(score, opts.sensitivity),
      z: Math.round(z * 100) / 100,
      modelsEvaluated: modelsRan,
      reasons: reasons,
      reassurances: reassurances,
      contributions: contributions,
      notEvaluated: notEvaluated,
      overrides: overrides,
    };
  }

  return { FEATURES: FEATURES, BIAS: BIAS, BANDS: BANDS, scoreEmail: scoreEmail, verdictFor: verdictFor, sigmoid: sigmoid };
})();

if (typeof module !== 'undefined') module.exports = Scoring;
