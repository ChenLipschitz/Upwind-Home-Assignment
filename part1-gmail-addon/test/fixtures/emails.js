// Normalized email objects, the same shape Extract.js produces in Apps Script.
// `models` is the model-service output (urls: [{url, p}], text: p): the values the real models
// (model-service/fetch-models.mjs) give for exactly these links and "subject\n\nbody" texts.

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
    models: { urls: [{ url: 'https://securityweekly.us1.list-manage.com/track/click?u=abc', p: 0.976 }, { url: 'https://bit.ly/3kTalks', p: 0.996 }], text: 0.009 },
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
    models: { urls: [{ url: 'https://github.com/password_reset/abc123', p: 0 }], text: 0.973 },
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
    models: { urls: [{ url: 'http://paypa1-secure-login.xyz/verify/account.php', p: 1.0 }], text: 0.989 },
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
    models: { urls: [], text: 0.665 },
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
    models: { urls: [], text: 0.97 },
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
    models: { urls: [], text: 0.003 },
  },

  googleSetup: {
    // A real false positive (Malicious 60): DMARC-verified Google mail whose c.gle tracking link
    // and transactional wording both made the models fire. Model values as the card showed them.
    expected: { withModels: 'SAFE', modelsDown: 'SAFE' },
    seen: false,
    email: {
      ...base,
      from: { name: 'Google', address: 'no-reply@google.com', domain: 'google.com' },
      subject: '✅ חן, finish setting up your Linux with Google',
      bodyText: "חן, you're almost done setting Google up on your Linux. Take a minute to set up Google apps & settings on your new device. Finish setup. This email was sent to chenlipy@gmail.com because you recently signed into your Google Account on your Linux device.",
      links: [link('https://c.gle/ANiao5qL1c8yW3X7kQ2b9vT0eR4uYzN1mP6sH8dF', 'Finish setup')],
    },
    models: { urls: [{ url: 'https://c.gle/ANiao5qL1c8yW3X7kQ2b9vT0eR4uYzN1mP6sH8dF', p: 0.997 }], text: 0.96 },
  },
};
