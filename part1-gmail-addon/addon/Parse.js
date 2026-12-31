/**
 * Pure parsing helpers: headers, addresses, domains, links.
 * No Apps Script APIs here, so this file is unit-tested in Node.
 */
var Parse = (function (Data) {
  var MULTI_PART_SUFFIXES = Data.MULTI_PART_SUFFIXES;
  var HOSTING_SUFFIXES = Data.HOSTING_SUFFIXES;

  function unfoldHeaders(headerBlock) {
    return headerBlock.replace(/\r?\n[ \t]+/g, ' ');
  }

  /** Raw RFC 822 message (or just its header block) → [{name, value}] in original order. */
  function parseHeaders(raw) {
    var end = raw.search(/\r?\n\r?\n/);
    var block = unfoldHeaders(end === -1 ? raw : raw.slice(0, end));
    var headers = [];
    block.split(/\r?\n/).forEach(function (line) {
      var i = line.indexOf(':');
      if (i > 0) headers.push({ name: line.slice(0, i).trim().toLowerCase(), value: line.slice(i + 1).trim() });
    });
    return headers;
  }

  function headerValues(headers, name) {
    return headers.filter(function (h) { return h.name === name; }).map(function (h) { return h.value; });
  }

  var B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

  function base64Bytes(s) {
    var bytes = [];
    var buf = 0;
    var bits = 0;
    s.replace(/[^A-Za-z0-9+/]/g, '').split('').forEach(function (c) {
      buf = (buf << 6) | B64.indexOf(c);
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        bytes.push((buf >> bits) & 0xff);
      }
    });
    return bytes;
  }

  // Apps Script has no TextDecoder, so decode UTF-8 by hand (invalid sequences → U+FFFD).
  function utf8(bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i++) {
      var b = bytes[i];
      var n = b >= 0xf0 ? 3 : b >= 0xe0 ? 2 : b >= 0xc0 ? 1 : 0;
      if (b >= 0x80 && n === 0) { out += '�'; continue; }
      var cp = n ? b & (0x3f >> n) : b;
      for (var k = 0; k < n; k++) cp = (cp << 6) | ((bytes[++i] || 0) & 0x3f);
      out += String.fromCodePoint(cp > 0x10ffff ? 0xfffd : cp);
    }
    return out;
  }

  function latin1(bytes) {
    return bytes.map(function (b) { return String.fromCharCode(b); }).join('');
  }

  /**
   * RFC 2047 encoded words: =?UTF-8?B?15fXnyDXnNeZ16TXqdeZ16U=?= → "חן ליפשיץ".
   * Must run before any name check: otherwise "PayPal" could hide inside base64.
   */
  function decodeMimeWords(s) {
    return String(s || '')
      .replace(/(\?=)\s+(=\?)/g, '$1$2') // whitespace between encoded words is dropped
      .replace(/=\?([^?]+)\?([bq])\?([^?]*)\?=/gi, function (all, charset, enc, text) {
        var bytes = enc.toLowerCase() === 'b'
          ? base64Bytes(text)
          : latin1Bytes(text.replace(/_/g, ' ').replace(/=([0-9a-f]{2})/gi, function (m, h) { return String.fromCharCode(parseInt(h, 16)); }));
        return /^utf-?8$/i.test(charset) ? utf8(bytes) : latin1(bytes);
      });
  }

  function latin1Bytes(s) {
    return s.split('').map(function (c) { return c.charCodeAt(0) & 0xff; });
  }

  /** `"Name" <a@b.com>` / `a@b.com` / `Name <a@b.com>` → {name, address, domain}. */
  function parseAddress(value) {
    if (!value) return null;
    value = decodeMimeWords(value);
    var m = value.match(/^\s*(?:"?([^"<]*?)"?\s*)?<([^>]+)>/);
    var name = '';
    var address = value.trim();
    if (m) {
      name = (m[1] || '').trim();
      address = m[2].trim();
    }
    address = address.toLowerCase();
    var at = address.lastIndexOf('@');
    if (at < 1) return null;
    return { name: name, address: address, domain: address.slice(at + 1) };
  }

  /**
   * Authentication-Results → {spf, dkim, dmarc}. Only the header added by Gmail itself
   * (authserv-id mx.google.com) is trusted. A sender can put any Authentication-Results
   * header into their own message, so taking the first one blindly could be spoofed.
   */
  function parseAuthResults(headers) {
    var trusted = headerValues(headers, 'authentication-results').filter(function (v) {
      return /^\s*mx\.google\.com\s*;/i.test(v);
    })[0];
    if (!trusted) return null;
    function results(method) {
      var re = new RegExp('\\b' + method + '=([a-z]+)', 'gi');
      var out = [];
      var m;
      while ((m = re.exec(trusted))) out.push(m[1].toLowerCase());
      return out;
    }
    var dkim = results('dkim');
    return {
      spf: results('spf')[0] || 'none',
      // Several DKIM signatures are common; one valid signature is enough.
      dkim: dkim.indexOf('pass') !== -1 ? 'pass' : dkim[0] || 'none',
      dmarc: results('dmarc')[0] || 'none',
    };
  }

  function hostOf(url) {
    var m = String(url).match(/^[a-z][a-z0-9+.-]*:\/\/([^/?#]*)/i);
    if (!m) return '';
    var authority = m[1];
    var host = authority.slice(authority.lastIndexOf('@') + 1);
    if (host.charAt(0) === '[') return host.slice(0, host.indexOf(']') + 1).toLowerCase();
    return host.replace(/:\d+$/, '').replace(/\.$/, '').toLowerCase();
  }

  function isIpHost(host) {
    return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.charAt(0) === '[';
  }

  function endsWithSuffix(host, suffix) {
    return host === suffix || host.slice(-(suffix.length + 1)) === '.' + suffix;
  }

  /** Approximate "registrable domain" (eTLD+1): mail.paypal.co.uk → paypal.co.uk. */
  function registrableDomain(host) {
    host = String(host || '').toLowerCase().replace(/\.$/, '');
    if (!host || isIpHost(host)) return host;
    var labels = host.split('.');
    var suffixes = MULTI_PART_SUFFIXES.concat(HOSTING_SUFFIXES);
    for (var i = 0; i < suffixes.length; i++) {
      if (endsWithSuffix(host, suffixes[i]) && host !== suffixes[i]) {
        var n = suffixes[i].split('.').length + 1;
        return labels.slice(-n).join('.');
      }
    }
    return labels.slice(-2).join('.');
  }

  function isHostingDomain(host) {
    return HOSTING_SUFFIXES.some(function (s) { return endsWithSuffix(host, s) && host !== s; });
  }

  var ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' };
  function decodeEntities(s) {
    return s.replace(/&(#x?[0-9a-f]+|[a-z]+);/gi, function (all, code) {
      if (code.charAt(0) === '#') {
        var n = code.charAt(1).toLowerCase() === 'x' ? parseInt(code.slice(2), 16) : parseInt(code.slice(1), 10);
        return isNaN(n) ? all : String.fromCharCode(n);
      }
      return ENTITIES[code.toLowerCase()] || all;
    });
  }

  function htmlToText(html) {
    return decodeEntities(
      String(html || '')
        .replace(/<(script|style|head)[\s\S]*?<\/\1>/gi, ' ')
        .replace(/<br\s*\/?>|<\/(p|div|tr|li|h\d)>/gi, '\n')
        .replace(/<[^>]+>/g, ' ')
    ).replace(/[ \t\f\v]+/g, ' ').replace(/\n\s*\n+/g, '\n').trim();
  }

  var MAX_LINKS = 50;
  var MAX_UNWRAP = 3;

  function queryParam(url, name) {
    var m = url.match(new RegExp('[?&]' + name + '=([^&#]*)'));
    if (!m) return null;
    try {
      return decodeURIComponent(m[1].replace(/\+/g, ' '));
    } catch (err) {
      return null;
    }
  }

  // Redirectors whose real destination sits in the URL itself. Phishing hides behind them:
  // reputation lookups and the URL model would otherwise only see the wrapper.
  var REDIRECTORS = [
    { host: /^(www\.)?google\.[a-z.]+$/, path: /^\/url$/, target: function (u) { return queryParam(u, 'q') || queryParam(u, 'url'); } },
    { host: /(^|\.)safelinks\.protection\.outlook\.com$/, target: function (u) { return queryParam(u, 'url'); } },
    { host: /^urldefense\.com$/, path: /^\/v3\/__/, target: function (u) { return (u.match(/\/v3\/__(.+?)__;/) || [])[1]; } },
    { host: /^urldefense\.proofpoint\.com$/, path: /^\/v2\/url$/, target: function (u) {
      var v = (u.match(/[?&]u=([^&#]*)/) || [])[1];
      if (!v) return null;
      try {
        return decodeURIComponent(v.replace(/-/g, '%').replace(/_/g, '/'));
      } catch (err) {
        return null;
      }
    } },
    { host: /^(l|lm)\.facebook\.com$/, path: /^\/l\.php$/, target: function (u) { return queryParam(u, 'u'); } },
    { host: /^(www\.)?youtube\.com$/, path: /^\/redirect$/, target: function (u) { return queryParam(u, 'q'); } },
  ];

  function pathOf(url) {
    return (String(url).match(/^[a-z][a-z0-9+.-]*:\/\/[^/?#]*(\/[^?#]*)?/i) || [])[1] || '/';
  }

  /** https://www.google.com/url?q=https://evil.xyz → {href: 'https://evil.xyz', via: 'www.google.com'}. */
  function unwrapRedirect(href) {
    var via = null;
    for (var i = 0; i < MAX_UNWRAP; i++) {
      var host = hostOf(href);
      var r = REDIRECTORS.filter(function (d) { return d.host.test(host) && (!d.path || d.path.test(pathOf(href))); })[0];
      var inner = r && r.target(href);
      if (!inner || !/^https?:\/\//i.test(inner)) break;
      via = via || host;
      href = inner.trim();
    }
    return { href: href, via: via };
  }

  /**
   * Links from the HTML body (href + visible text) plus bare URLs in the plain body.
   * Known redirect wrappers are unwrapped: `href` is the real destination, `via` the wrapper host.
   */
  function extractLinks(html, plain) {
    var links = [];
    var seen = {};
    function add(href, text) {
      href = decodeEntities(String(href || '').trim());
      if (!/^https?:\/\//i.test(href) || links.length >= MAX_LINKS) return;
      var u = unwrapRedirect(href);
      var key = u.href + '\u0000' + text;
      if (seen[key]) return;
      seen[key] = true;
      var link = { href: u.href, text: text, host: hostOf(u.href) };
      if (u.via) link.via = u.via;
      links.push(link);
    }
    var anchor = /<a\b[^>]*?\bhref\s*=\s*(["'])([\s\S]*?)\1[^>]*>([\s\S]*?)<\/a>/gi;
    var m;
    while ((m = anchor.exec(html || ''))) add(m[2], htmlToText(m[3]).slice(0, 200));
    var bare = /https?:\/\/[^\s<>"')\]]+/gi;
    var hrefs = links.map(function (l) { return l.href; });
    while ((m = bare.exec(plain || ''))) {
      if (hrefs.indexOf(unwrapRedirect(m[0]).href) === -1) add(m[0], '');
    }
    return links;
  }

  return {
    parseHeaders: parseHeaders,
    headerValues: headerValues,
    parseAddress: parseAddress,
    decodeMimeWords: decodeMimeWords,
    parseAuthResults: parseAuthResults,
    hostOf: hostOf,
    isIpHost: isIpHost,
    registrableDomain: registrableDomain,
    isHostingDomain: isHostingDomain,
    htmlToText: htmlToText,
    extractLinks: extractLinks,
    unwrapRedirect: unwrapRedirect,
  };
})(typeof DetectionData !== 'undefined' ? DetectionData : require('./DetectionData.js'));

if (typeof module !== 'undefined') module.exports = Parse;
