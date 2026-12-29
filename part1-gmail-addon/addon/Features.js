/**
 * Feature extraction: email object → { featureId: { value: 0..1 | null, evidence } }.
 * value null = "not evaluated" (missing data), never treated as "safe".
 * Pure functions, unit-tested in Node.
 */
var Features = (function (Parse) {
  var BRANDS = [
    { name: 'PayPal', keywords: ['paypal'], domains: ['paypal.com', 'paypal.me', 'paypal-communication.com'] },
    { name: 'Microsoft', keywords: ['microsoft', 'office365', 'outlook', 'onedrive', 'sharepoint'],
      domains: ['microsoft.com', 'microsoftonline.com', 'office.com', 'office365.com', 'outlook.com', 'live.com',
        'hotmail.com', 'sharepoint.com', 'onmicrosoft.com', 'onedrive.com', 'microsoft365.com'] },
    { name: 'Google', keywords: ['google', 'gmail'], domains: ['google.com', 'gmail.com', 'googlemail.com', 'youtube.com', 'goo.gl', 'googleusercontent.com'] },
    { name: 'Apple', keywords: ['apple', 'icloud', 'appleid'], domains: ['apple.com', 'icloud.com', 'me.com'] },
    { name: 'Amazon', keywords: ['amazon', 'aws'], domains: ['amazon.com', 'amazon.co.uk', 'amazon.de', 'amazonaws.com', 'aws.amazon.com', 'amazonses.com', 'a2z.com'] },
    { name: 'Netflix', keywords: ['netflix'], domains: ['netflix.com'] },
    { name: 'Facebook', keywords: ['facebook', 'instagram', 'whatsapp', 'meta'], domains: ['facebook.com', 'facebookmail.com', 'instagram.com', 'whatsapp.com', 'meta.com'] },
    { name: 'LinkedIn', keywords: ['linkedin'], domains: ['linkedin.com'] },
    { name: 'Dropbox', keywords: ['dropbox'], domains: ['dropbox.com', 'dropboxmail.com'] },
    { name: 'DocuSign', keywords: ['docusign'], domains: ['docusign.com', 'docusign.net'] },
    { name: 'DHL', keywords: ['dhl'], domains: ['dhl.com', 'dhl.de'] },
    { name: 'FedEx', keywords: ['fedex'], domains: ['fedex.com'] },
    { name: 'UPS', keywords: ['ups'], domains: ['ups.com'] },
    { name: 'Coinbase', keywords: ['coinbase'], domains: ['coinbase.com'] },
    { name: 'Binance', keywords: ['binance'], domains: ['binance.com'] },
    { name: 'MetaMask', keywords: ['metamask'], domains: ['metamask.io'] },
    { name: 'Adobe', keywords: ['adobe'], domains: ['adobe.com'] },
    { name: 'Zoom', keywords: ['zoom'], domains: ['zoom.us', 'zoom.com'] },
    { name: 'Slack', keywords: ['slack'], domains: ['slack.com'] },
    { name: 'GitHub', keywords: ['github'], domains: ['github.com', 'github.io'] },
    { name: 'Okta', keywords: ['okta'], domains: ['okta.com', 'oktapreview.com'] },
    { name: 'Chase', keywords: ['chase'], domains: ['chase.com'] },
    { name: 'Wells Fargo', keywords: ['wellsfargo'], domains: ['wellsfargo.com'] },
    { name: 'Bank of America', keywords: ['bankofamerica'], domains: ['bankofamerica.com', 'bofa.com'] },
  ];

  var FREEMAIL = ['gmail.com', 'googlemail.com', 'yahoo.com', 'outlook.com', 'hotmail.com', 'live.com', 'aol.com',
    'icloud.com', 'me.com', 'proton.me', 'protonmail.com', 'gmx.com', 'gmx.de', 'mail.ru', 'yandex.ru', 'zoho.com'];

  // Click-tracking / redirect domains of mainstream email platforms. Links through them
  // legitimately differ from their visible text, and the URL model over-fires on them.
  var KNOWN_INFRA = ['list-manage.com', 'mailchimp.com', 'mcusercontent.com', 'sendgrid.net', 'mandrillapp.com',
    'hubspotlinks.com', 'hs-sites.com', 'mktoweb.com', 'mailgun.org', 'sparkpostmail.com', 'exacttarget.com',
    'salesforce.com', 'safelinks.protection.outlook.com', 'google.com', 'microsoftonline.com', 'microsoft.com',
    'zoom.us', 'linkedin.com', 'github.com', 'slack.com', 'notion.so', 'atlassian.net', 'substack.com'];

  var SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly', 'cutt.ly',
    'shorturl.at', 'tiny.cc', 'rb.gy', 't.ly', 's.id'];

  var RISKY_TLDS = ['zip', 'mov', 'xyz', 'top', 'click', 'country', 'gq', 'tk', 'ml', 'cf', 'ga', 'work', 'support',
    'rest', 'cam', 'icu', 'lol', 'monster', 'quest', 'sbs', 'cfd'];

  var PRESSURE_PHRASES = [
    // urgency
    'urgent', 'immediately', 'within 24 hours', 'within 48 hours', 'act now', 'final notice', 'last warning',
    'will be suspended', 'has been suspended', 'will be closed', 'permanently closed', 'expires today', 'as soon as possible',
    // credentials / account
    'verify your account', 'verify your identity', 'confirm your password', 'confirm your account', 'update your information',
    'unusual activity', 'suspicious activity', 'unusual sign-in', 'security alert', 'reset your password', 'login to your account',
    'sign in to your account', 'validate your', 'reactivate',
    // money
    'wire transfer', 'bank details', 'bank account', 'gift card', 'payment failed', 'overdue', 'outstanding invoice',
    'bitcoin', 'crypto wallet', 'refund', 'keep this confidential',
  ];

  var EXECUTABLE_EXT = ['exe', 'scr', 'com', 'pif', 'bat', 'cmd', 'js', 'jse', 'vbs', 'vbe', 'wsf', 'wsh', 'hta', 'ps1',
    'msi', 'jar', 'lnk', 'dll', 'cpl', 'reg', 'apk', 'app', 'dmg'];
  var DISK_IMAGE_EXT = ['iso', 'img', 'vhd', 'vhdx'];
  var HTML_EXT = ['html', 'htm', 'shtml', 'xhtml', 'svg'];
  var MACRO_EXT = ['docm', 'dotm', 'xlsm', 'xltm', 'xlam', 'pptm', 'potm', 'ppsm'];
  var ARCHIVE_EXT = ['zip', 'rar', '7z', 'tar', 'gz', 'cab'];
  var DOCUMENT_EXT = ['pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'jpg', 'jpeg', 'png'];

  function feature(value, evidence) {
    return { value: value, evidence: evidence || '' };
  }

  function inList(domain, list) {
    return list.some(function (d) { return domain === d || domain.slice(-(d.length + 1)) === '.' + d; });
  }

  // Map visually confusable characters to one canonical "skeleton".
  function skeleton(s) {
    return s.toLowerCase().replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/[0]/g, 'o').replace(/[1il|]/g, 'l')
      .replace(/3/g, 'e').replace(/5/g, 's').replace(/[@4]/g, 'a').replace(/-/g, '');
  }

  function levenshtein(a, b) {
    var prev = [];
    for (var j = 0; j <= b.length; j++) prev[j] = j;
    for (var i = 1; i <= a.length; i++) {
      var cur = [i];
      for (j = 1; j <= b.length; j++) {
        cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a.charAt(i - 1) === b.charAt(j - 1) ? 0 : 1));
      }
      prev = cur;
    }
    return prev[b.length];
  }

  function brandOwns(brand, registrable) {
    return brand.domains.some(function (d) { return registrable === d || Parse.registrableDomain(d) === registrable; });
  }

  /**
   * Does this host imitate a known brand? → {value, reason} or null.
   * paypa1.com (homoglyph), paypai.com (edit distance), paypal-secure.com (brand + extra
   * words), paypal.com.verify.info (brand in a subdomain), xn--pypal-4ve.com (punycode).
   */
  function brandImpersonation(host) {
    var reg = Parse.registrableDomain(host);
    if (!reg || Parse.isIpHost(reg)) return null;
    var sld = reg.split('.')[0];
    var subLabels = host.slice(0, Math.max(0, host.length - reg.length - 1)).split(/[.-]/);
    var best = null;
    function consider(value, reason) {
      if (!best || value > best.value) best = { value: value, reason: reason };
    }
    if (/(^|\.)xn--/.test(host)) consider(0.8, '"' + host + '" uses punycode (look-alike Unicode characters)');
    BRANDS.forEach(function (brand) {
      if (brandOwns(brand, reg)) return;
      brand.keywords.forEach(function (kw) {
        if (kw.length < 4) {
          // Short brands (ups, aws) only count as an exact token match, to avoid noise.
          if (sld.split('-').indexOf(kw) !== -1 && sld !== kw) {
            consider(0.6, '"' + reg + '" includes the brand name "' + brand.name + '" but is not a ' + brand.name + ' domain');
          }
          return;
        }
        if (sld !== kw && skeleton(sld) === skeleton(kw)) {
          consider(1.0, '"' + reg + '" imitates ' + brand.name + ' with look-alike characters');
        } else if (sld !== kw && kw.length >= 5 && levenshtein(sld, kw) <= 1) {
          consider(0.9, '"' + reg + '" is one character away from ' + brand.name);
        } else if (sld !== kw && kw.length >= 8 && levenshtein(sld, kw) <= 2) {
          consider(0.7, '"' + reg + '" is spelled almost like ' + brand.name);
        } else if (sld.indexOf(kw) !== -1) {
          consider(0.8, '"' + reg + '" contains "' + kw + '" but is not a ' + brand.name + ' domain');
        } else if (sld === kw) {
          consider(0.8, '"' + reg + '" uses the ' + brand.name + ' name on a domain ' + brand.name + ' does not use');
        }
        if (subLabels.indexOf(kw) !== -1) {
          consider(0.9, '"' + host + '" puts "' + kw + '" in a subdomain of unrelated "' + reg + '"');
        }
      });
    });
    return best;
  }

  // ---------------------------------------------------------------- auth & identity

  function authFeatures(auth) {
    if (!auth) {
      var missing = feature(null, 'No Gmail authentication results found');
      return { spf_fail: missing, dkim_fail: missing, dmarc_fail: missing };
    }
    var spf = { fail: 1, softfail: 0.6, permerror: 0.5, neutral: 0.3, none: 0.3 }[auth.spf];
    var dkim = { fail: 1, permerror: 0.5, neutral: 0.3, none: 0.4 }[auth.dkim];
    var dmarc = { fail: 1, permerror: 0.5, none: 0.2 }[auth.dmarc];
    return {
      spf_fail: feature(spf || 0, spf ? 'SPF result: ' + auth.spf + ' — the sending server is not authorized for this domain' : 'SPF ' + auth.spf),
      dkim_fail: feature(dkim || 0, dkim ? 'DKIM result: ' + auth.dkim + ' — no valid signature from the sender' : 'DKIM ' + auth.dkim),
      dmarc_fail: feature(dmarc || 0, dmarc ? 'DMARC result: ' + auth.dmarc + ' — the From domain did not authenticate this email' : 'DMARC ' + auth.dmarc),
    };
  }

  function senderAuthenticated(auth, from) {
    if (!auth || !from) return feature(null, '');
    var org = !inList(from.domain, FREEMAIL);
    if (auth.dmarc === 'pass' && org) {
      return feature(1, 'DMARC passed: the email really comes from ' + Parse.registrableDomain(from.domain));
    }
    return feature(0, auth.dmarc === 'pass' ? 'DMARC passed, but for a free-mail domain anyone can register on' : '');
  }

  function identityFeatures(email, ctx) {
    var from = email.from;
    var out = {};
    var fromReg = from ? Parse.registrableDomain(from.domain) : '';

    if (!from) {
      out.reply_to_mismatch = out.return_path_mismatch = out.display_name_impersonation = out.lookalike_sender = feature(null, 'No From address');
    } else {
      var rt = email.replyTo;
      var rtReg = rt ? Parse.registrableDomain(rt.domain) : '';
      out.reply_to_mismatch = rt && rtReg !== fromReg
        ? feature(1, 'Replies go to ' + rt.address + ', not to the sender\'s domain ' + fromReg)
        : feature(0, '');

      var rp = email.returnPath;
      var rpReg = rp ? Parse.registrableDomain(rp.domain) : '';
      out.return_path_mismatch = rp && rpReg !== fromReg
        ? feature(1, 'Bounce address domain (' + rpReg + ') differs from the sender\'s domain (' + fromReg + ')')
        : feature(0, '');

      out.display_name_impersonation = displayNameImpersonation(from, fromReg);

      var imp = brandImpersonation(from.domain);
      out.lookalike_sender = imp ? feature(imp.value, 'Sender domain ' + imp.reason) : feature(0, '');
    }

    out.unknown_sender = ctx.senderSeenBefore === null || ctx.senderSeenBefore === undefined
      ? feature(null, '')
      : feature(ctx.senderSeenBefore ? 0 : 1, ctx.senderSeenBefore ? '' : 'First email you have scanned from ' + (from ? from.address : 'this sender'));
    return out;
  }

  function displayNameImpersonation(from, fromReg) {
    var name = from.name || '';
    var embedded = name.match(/[a-z0-9._%+-]+@([a-z0-9.-]+\.[a-z]{2,})/i);
    if (embedded && Parse.registrableDomain(embedded[1].toLowerCase()) !== fromReg) {
      return feature(1, 'Display name shows the address "' + embedded[0] + '" but the email is from ' + from.address);
    }
    var lower = name.toLowerCase();
    for (var i = 0; i < BRANDS.length; i++) {
      var brand = BRANDS[i];
      var named = [brand.name.toLowerCase()].concat(brand.keywords.filter(function (k) { return k.length >= 4; }))
        .some(function (w) { return new RegExp('(^|[^a-z])' + w + '([^a-z]|$)').test(lower); });
      if (named && !brandOwns(brand, fromReg)) {
        return feature(0.8, 'Display name says "' + name + '" but the email comes from ' + fromReg + ', not a ' + brand.name + ' domain');
      }
    }
    return feature(0, '');
  }

  // ---------------------------------------------------------------- links

  function looksLikeUrlText(text) {
    var t = text.trim().replace(/^https?:\/\//i, '').split(/[/?#\s]/)[0];
    return /^([a-z0-9-]+\.)+[a-z]{2,}$/i.test(t) ? t.toLowerCase() : null;
  }

  function linkTextMismatch(links) {
    var best = feature(0, '');
    links.forEach(function (l) {
      var shown = looksLikeUrlText(l.text || '');
      if (!shown) return;
      var shownReg = Parse.registrableDomain(shown);
      var realReg = Parse.registrableDomain(l.host);
      if (!realReg || shownReg === realReg) return;
      if (inList(l.host, KNOWN_INFRA)) {
        if (best.value < 0.3) best = feature(0.3, 'Link text shows ' + shown + ' but goes through ' + realReg + ' (a known mail-tracking service)');
      } else {
        best = feature(1, 'Link text shows ' + shown + ' but the link goes to ' + realReg);
      }
    });
    return best;
  }

  function urlStructure(link) {
    var host = link.host;
    var reg = Parse.registrableDomain(host);
    var checks = [];
    if (Parse.isIpHost(host)) checks.push([1, 'links to a raw IP address (' + host + ')']);
    var authority = (link.href.match(/^[a-z]+:\/\/([^/?#]*)/i) || [])[1] || '';
    if (authority.indexOf('@') !== -1) checks.push([1, 'hides its real destination with "@" (' + host + ')']);
    var imp = brandImpersonation(host);
    if (imp) checks.push([imp.value, imp.reason]);
    if (Parse.isHostingDomain(host)) checks.push([0.5, 'is hosted on a free hosting platform (' + host + ')']);
    if (SHORTENERS.indexOf(reg) !== -1) checks.push([0.5, 'uses a link shortener (' + reg + ') that hides the destination']);
    var tld = reg.split('.').pop();
    if (RISKY_TLDS.indexOf(tld) !== -1) checks.push([0.5, 'uses the high-abuse top-level domain ".' + tld + '" (' + reg + ')']);
    if (host.split('.').length - reg.split('.').length > 3) checks.push([0.5, 'has an unusually deep subdomain (' + host + ')']);
    if (/^http:\/\//i.test(link.href)) checks.push([0.3, 'is not encrypted (http://' + host + ')']);
    return checks.sort(function (a, b) { return b[0] - a[0]; })[0] || null;
  }

  function suspiciousUrl(links) {
    var best = null;
    links.forEach(function (l) {
      var c = urlStructure(l);
      if (c && (!best || c[0] > best[0])) best = c;
    });
    return best ? feature(best[0], 'A link ' + best[1]) : feature(0, '');
  }

  // ---------------------------------------------------------------- content & attachments

  function pressureLanguage(subject, text) {
    var hay = (subject + '\n' + text).toLowerCase();
    var hits = PRESSURE_PHRASES.filter(function (p) { return hay.indexOf(p) !== -1; });
    if (!hits.length) return feature(0, '');
    return feature(Math.min(1, hits.length / 3), 'Uses pressure or credential language: ' +
      hits.slice(0, 3).map(function (h) { return '"' + h + '"'; }).join(', '));
  }

  function htmlForm(html) {
    if (/<input[^>]+type\s*=\s*["']?password/i.test(html || '')) return feature(1, 'The email contains a password field');
    if (/<form[\s>]/i.test(html || '')) return feature(1, 'The email contains an embedded form that can submit data');
    return feature(0, '');
  }

  function attachmentRisk(att) {
    var name = String(att.name || '').toLowerCase().trim();
    var parts = name.split('.');
    var ext = parts.length > 1 ? parts.pop() : '';
    var inner = parts.length > 1 ? parts[parts.length - 1] : '';
    if (inner && DOCUMENT_EXT.indexOf(inner) !== -1 && EXECUTABLE_EXT.concat(HTML_EXT, DISK_IMAGE_EXT).indexOf(ext) !== -1) {
      return [1, '"' + att.name + '" disguises a .' + ext + ' file as a .' + inner];
    }
    if (EXECUTABLE_EXT.indexOf(ext) !== -1) return [1, '"' + att.name + '" is an executable or script'];
    if (DISK_IMAGE_EXT.indexOf(ext) !== -1) return [0.9, '"' + att.name + '" is a disk image, often used to smuggle malware past filters'];
    if (HTML_EXT.indexOf(ext) !== -1) return [0.8, '"' + att.name + '" is an HTML/SVG file that can open a fake login page locally'];
    if (MACRO_EXT.indexOf(ext) !== -1) return [0.8, '"' + att.name + '" is a macro-enabled Office document'];
    if (ARCHIVE_EXT.indexOf(ext) !== -1) return [0.3, '"' + att.name + '" is an archive whose contents can\'t be inspected'];
    return null;
  }

  function dangerousAttachment(attachments) {
    var best = null;
    (attachments || []).forEach(function (a) {
      var r = attachmentRisk(a);
      if (r && (!best || r[0] > best[0])) best = r;
    });
    return best ? feature(best[0], best[1]) : feature(0, '');
  }

  // ---------------------------------------------------------------- public API

  /** Rule features computed from the email alone (+ ctx.senderSeenBefore). */
  function ruleFeatures(email, ctx) {
    var out = authFeatures(email.auth);
    out.sender_authenticated = senderAuthenticated(email.auth, email.from);
    var identity = identityFeatures(email, ctx || {});
    Object.keys(identity).forEach(function (k) { out[k] = identity[k]; });
    out.link_text_mismatch = linkTextMismatch(email.links);
    out.suspicious_url = suspiciousUrl(email.links);
    out.pressure_language = pressureLanguage(email.subject || '', email.bodyText || '');
    out.html_form = htmlForm(email.bodyHtml);
    out.dangerous_attachment = dangerousAttachment(email.attachments);
    return out;
  }

  /**
   * Threat-intel features. intel = { reputation: {checked, hits:[{url, source, threat}]},
   * domainAges: {checked, ages:{domain: days}} }; missing parts → not evaluated.
   */
  function intelFeatures(intel) {
    intel = intel || {};
    var out = {};
    var rep = intel.reputation;
    if (!rep || !rep.checked) {
      out.threat_intel = feature(null, 'URL reputation not checked');
    } else if (rep.hits.length) {
      var h = rep.hits[0];
      out.threat_intel = feature(1, Parse.hostOf(h.url) + ' is on the ' + h.source + ' blocklist (' + h.threat + ')');
    } else {
      out.threat_intel = feature(0, '');
    }
    var ages = intel.domainAges;
    if (!ages || !ages.checked) {
      out.new_domain = feature(null, 'Domain age not checked');
    } else {
      var youngest = null;
      Object.keys(ages.ages).forEach(function (d) {
        var days = ages.ages[d];
        if (typeof days === 'number' && (!youngest || days < youngest.days)) youngest = { domain: d, days: days };
      });
      if (youngest && youngest.days < 30) out.new_domain = feature(1, youngest.domain + ' was registered only ' + youngest.days + ' days ago');
      else if (youngest && youngest.days < 90) out.new_domain = feature(0.5, youngest.domain + ' was registered ' + youngest.days + ' days ago');
      else out.new_domain = feature(0, '');
    }
    return out;
  }

  /**
   * Model features from the in-browser deep scan. scores = { urls: [{url, p}], text: p }.
   * Links on known mail/SaaS infrastructure are skipped: the URL model is not
   * calibrated on them (e.g. tracking redirects score ~1.0).
   */
  function modelFeatures(scores) {
    if (!scores) {
      return {
        url_model: feature(null, 'Run "Deep scan" to check links with the on-device model'),
        text_model: feature(null, 'Run "Deep scan" to check the wording with the on-device model'),
      };
    }
    var top = null;
    (scores.urls || []).forEach(function (u) {
      if (inList(Parse.hostOf(u.url), KNOWN_INFRA)) return;
      if (!top || u.p > top.p) top = u;
    });
    return {
      url_model: top
        ? feature(top.p, 'On-device URL model: ' + Math.round(top.p * 100) + '% phishing-like (' + Parse.hostOf(top.url) + ')')
        : feature(0, ''),
      text_model: typeof scores.text === 'number'
        ? feature(scores.text, 'On-device text model: wording is ' + Math.round(scores.text * 100) + '% phishing-like')
        : feature(null, ''),
    };
  }

  /** URLs worth sending to the deep scan / reputation APIs (deduplicated, capped). */
  function scanUrls(links, max) {
    var urls = [];
    links.forEach(function (l) {
      if (urls.indexOf(l.href) === -1 && urls.length < (max || 20)) urls.push(l.href);
    });
    return urls;
  }

  return {
    ruleFeatures: ruleFeatures,
    intelFeatures: intelFeatures,
    modelFeatures: modelFeatures,
    scanUrls: scanUrls,
    brandImpersonation: brandImpersonation,
    isFreemail: function (domain) { return inList(domain, FREEMAIL); },
  };
})(typeof Parse !== 'undefined' ? Parse : require('./Parse.js'));

if (typeof module !== 'undefined') module.exports = Features;
