/**
 * Detection data: the lists the rules in Parse.js and Features.js use. Data only, no logic, so
 * updating a list (a new brand domain, a new shortener) is a data-only change. Loaded first
 * (see filePushOrder in .clasp.json).
 */
var DetectionData = (function () {
  // Multi-label public suffixes we care about. Not the full PSL (see README limitations).
  var MULTI_PART_SUFFIXES = [
    'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au', 'co.jp', 'co.il',
    'org.il', 'ac.il', 'gov.il', 'com.br', 'co.in', 'co.nz', 'com.mx', 'co.za', 'com.cn',
    'com.sg', 'com.tr', 'com.hk', 'co.kr',
  ];
  // Hosting platforms where every subdomain belongs to a different owner.
  var HOSTING_SUFFIXES = [
    'web.app', 'firebaseapp.com', 'github.io', 'herokuapp.com', 'blogspot.com', 'netlify.app',
    'vercel.app', 'pages.dev', 'workers.dev', 'azurewebsites.net', 'appspot.com', 'wixsite.com',
    'weebly.com', 'ngrok.io', 'ngrok-free.app', 'glitch.me', 'onrender.com', 'r2.dev',
    'sharepoint.com', 's3.amazonaws.com', 'googleusercontent.com',
  ];

  var BRANDS = [
    { name: 'PayPal', keywords: ['paypal'], domains: ['paypal.com', 'paypal.me', 'paypal-communication.com'] },
    { name: 'Microsoft', keywords: ['microsoft', 'office365', 'outlook', 'onedrive', 'sharepoint'],
      domains: ['microsoft.com', 'microsoftonline.com', 'office.com', 'office365.com', 'outlook.com', 'live.com',
        'hotmail.com', 'sharepoint.com', 'onmicrosoft.com', 'onedrive.com', 'microsoft365.com'] },
    { name: 'Google', keywords: ['google', 'gmail'], domains: ['google.com', 'gmail.com', 'googlemail.com', 'youtube.com', 'youtu.be', 'goo.gl',
      'googleusercontent.com', 'c.gle', 'goo.gle', 'g.co'] },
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
  // Redirectors that carry their destination in the URL (google.com/url, Safe Links, ...) are
  // unwrapped by Parse.extractLinks first, so the real destination is what gets scored.
  var KNOWN_INFRA = ['list-manage.com', 'mailchimp.com', 'mcusercontent.com', 'sendgrid.net', 'mandrillapp.com',
    'hubspotlinks.com', 'hs-sites.com', 'mktoweb.com', 'mailgun.org', 'sparkpostmail.com', 'exacttarget.com',
    'salesforce.com', 'google.com', 'microsoftonline.com', 'microsoft.com',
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

  return {
    MULTI_PART_SUFFIXES: MULTI_PART_SUFFIXES,
    HOSTING_SUFFIXES: HOSTING_SUFFIXES,
    BRANDS: BRANDS,
    FREEMAIL: FREEMAIL,
    KNOWN_INFRA: KNOWN_INFRA,
    SHORTENERS: SHORTENERS,
    RISKY_TLDS: RISKY_TLDS,
    PRESSURE_PHRASES: PRESSURE_PHRASES,
    EXECUTABLE_EXT: EXECUTABLE_EXT,
    DISK_IMAGE_EXT: DISK_IMAGE_EXT,
    HTML_EXT: HTML_EXT,
    MACRO_EXT: MACRO_EXT,
    ARCHIVE_EXT: ARCHIVE_EXT,
    DOCUMENT_EXT: DOCUMENT_EXT,
  };
})();

if (typeof module !== 'undefined') module.exports = DetectionData;
