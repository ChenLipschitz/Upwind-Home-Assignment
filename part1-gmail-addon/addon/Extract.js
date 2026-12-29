/**
 * GmailMessage → normalized email object (the shape Features.js consumes).
 * Only metadata of attachments is read (name, type, size), never their content.
 */
var MAX_BODY_CHARS = 20000;

function extractEmail(message) {
  var raw = message.getRawContent();
  var headers = Parse.parseHeaders(raw.slice(0, 64 * 1024)); // headers only; ignore the MIME body
  var first = function (name) { return Parse.headerValues(headers, name)[0] || ''; };

  var html = message.getBody() || '';
  var plain = message.getPlainBody() || Parse.htmlToText(html);
  var replyTo = Parse.parseAddress(first('reply-to'));
  var returnPath = Parse.parseAddress(first('return-path'));

  return {
    messageId: message.getId(),
    from: Parse.parseAddress(first('from') || message.getFrom()),
    replyTo: replyTo,
    returnPath: returnPath,
    auth: Parse.parseAuthResults(headers),
    subject: message.getSubject() || '',
    date: message.getDate().toISOString(),
    bodyText: plain.slice(0, MAX_BODY_CHARS),
    bodyHtml: html.slice(0, MAX_BODY_CHARS * 5),
    links: Parse.extractLinks(html, plain),
    attachments: message.getAttachments({ includeInlineImages: false }).map(function (a) {
      return { name: a.getName(), contentType: a.getContentType(), size: a.getSize() };
    }),
  };
}

/** Domains worth an RDAP age lookup: sender + link destinations, deduplicated. */
function domainsForAgeCheck(email) {
  var out = [];
  function add(host) {
    var d = Parse.registrableDomain(host);
    if (d && !Parse.isIpHost(d) && out.indexOf(d) === -1) out.push(d);
  }
  if (email.from) add(email.from.domain);
  email.links.forEach(function (l) { add(l.host); });
  return out;
}
