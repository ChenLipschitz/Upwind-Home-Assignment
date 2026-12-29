// Normalized email objects, the same shape Extract.js produces in Apps Script.
// `models` simulates the model-service output (urls: [{url, p}], text: p) using values the
// real models produce for similar inputs (see scripts/prepare_models.py output).

const base = {
  messageId: 'm1',
  subject: '',
  bodyText: '',
  bodyHtml: '',
  links: [],
  attachments: [],
  replyTo: null,
  returnPath: null,
  auth: { spf: 'pass', dkim: 'pass', dmarc: 'pass' },
};

function link(href, text) {
  return { href, text: text || '', host: new URL(href).hostname };
}

module.exports = {
  newsletter: {
    expected: { withModels: 'SAFE', modelsDown: 'SAFE' },
    seen: true,
    email: {
      ...base,
      from: { name: 'Cloud Security Weekly', address: 'news@securityweekly.com', domain: 'securityweekly.com' },
      returnPath: { address: 'bounce-123@mcsv.net', domain: 'mcsv.net' },
      subject: 'This week in cloud security',
      bodyText: 'Three talks from our conference, a new Kubernetes runtime guide. Unsubscribe or manage preferences.',
      links: [
        link('https://securityweekly.us1.list-manage.com/track/click?u=abc', 'securityweekly.com'),
        link('https://bit.ly/3kTalks', 'Watch the talks'),
      ],
    },
    models: { urls: [{ url: 'https://securityweekly.us1.list-manage.com/track/click?u=abc', p: 0.997 }, { url: 'https://bit.ly/3kTalks', p: 0.54 }], text: 0.11 },
  },

  githubReset: {
    // Legit transactional mail that *reads* like phishing: the text model says 0.92.
    expected: { withModels: 'SAFE', modelsDown: 'SAFE' },
    seen: false,
    email: {
      ...base,
      from: { name: 'GitHub', address: 'noreply@github.com', domain: 'github.com' },
      subject: '[GitHub] Please reset your password',
      bodyText: "We heard that you lost your GitHub password. Use the following link to reset your password. If you don't use this link within 3 hours, it will expire.",
      links: [link('https://github.com/password_reset/abc123', 'https://github.com/password_reset/abc123')],
    },
    models: { urls: [{ url: 'https://github.com/password_reset/abc123', p: 0.003 }], text: 0.92 },
  },

  paypalLookalike: {
    expected: { withModels: 'MALICIOUS', modelsDown: 'MALICIOUS' },
    seen: false,
    email: {
      ...base,
      from: { name: 'PayPal Service', address: 'service@paypa1.com', domain: 'paypa1.com' },
      auth: { spf: 'softfail', dkim: 'none', dmarc: 'fail' },
      subject: 'Your account has been suspended',
      bodyText: 'Dear customer, we noticed unusual activity. Verify your account within 24 hours or it will be closed.',
      links: [link('http://paypa1-secure-login.xyz/verify/account.php', 'www.paypal.com')],
    },
    models: { urls: [{ url: 'http://paypa1-secure-login.xyz/verify/account.php', p: 1.0 }], text: 0.99 },
  },

  becFreemail: {
    // CEO-fraud: no links, no attachments, authenticated gmail.com sender.
    // Without the models, rules can only reach "Suspicious"; the text model tips it over.
    expected: { withModels: 'MALICIOUS', modelsDown: 'SUSPICIOUS' },
    seen: false,
    email: {
      ...base,
      from: { name: 'Dana Cohen (CEO)', address: 'dana.cohen.ceo@gmail.com', domain: 'gmail.com' },
      replyTo: { address: 'dana.ceo.office@outlook.com', domain: 'outlook.com' },
      subject: 'Urgent request',
      bodyText: 'I need you to process an urgent wire transfer today. Our bank details have changed. Keep this confidential.',
    },
    models: { urls: [], text: 0.965 },
  },

  macroInvoice: {
    expected: { withModels: 'MALICIOUS', modelsDown: 'MALICIOUS' },
    seen: false,
    email: {
      ...base,
      from: { name: 'Accounts', address: 'billing@vendor-invoices.net', domain: 'vendor-invoices.net' },
      auth: { spf: 'pass', dkim: 'none', dmarc: 'none' },
      subject: 'Outstanding invoice #4471',
      bodyText: 'Please find the outstanding invoice attached. Enable editing to view.',
      attachments: [{ name: 'Invoice_4471.docm', contentType: 'application/vnd.ms-word.document.macroEnabled.12', size: 48211 }],
    },
    models: { urls: [], text: 0.85 },
  },

  teamLunch: {
    expected: { withModels: 'SAFE', modelsDown: 'SAFE' },
    seen: true,
    email: {
      ...base,
      from: { name: 'Noa Levi', address: 'noa@upwind.io', domain: 'upwind.io' },
      subject: 'Lunch moved to 1pm',
      bodyText: 'Hi all, lunch on Thursday is moved to 1pm because of the product review.',
    },
    models: { urls: [], text: 0.01 },
  },
};
