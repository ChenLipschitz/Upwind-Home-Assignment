// Stand-in for Apps Script's google.script.run / google.script.url in local dev.
// Payload mirrors a phishing email (see test/fixtures/emails.js).
(function () {
  var payload = {
    urls: [
      'http://paypa1-secure-login.xyz/verify/account.php',
      'https://www.paypal.com/myaccount/summary',
      'https://securityweekly.us1.list-manage.com/track/click?u=abc',
    ],
    text: 'Your account has been suspended\n\nDear customer, we noticed unusual activity. Verify your account within 24 hours or it will be closed.',
    models: {
      host: location.origin + '/models/',
      pathTemplate: '{model}/',
      url: { id: 'CrabInHoney/urlbert-tiny-v4-phishing-classifier', dtype: 'q8' },
      text: { id: 'onnx-community/bert-small-phishing-ONNX', dtype: 'q8' },
    },
  };
  var server = {
    getScanPayload: function () { return payload; },
    saveModelScores: function (id, scores) { window.__savedScores = scores; console.info('[shim] saveModelScores', JSON.stringify(scores)); return true; },
  };
  function runner(ok, fail) {
    var r = { withSuccessHandler: function (f) { return runner(f, fail); }, withFailureHandler: function (f) { return runner(ok, f); } };
    Object.keys(server).forEach(function (name) {
      r[name] = function () {
        var args = arguments;
        setTimeout(function () {
          try { (ok || function () {})(server[name].apply(null, args)); } catch (e) { (fail || console.error)(e); }
        }, 50);
      };
    });
    return r;
  }
  // In dev the page is the top window: record the close instead of closing the tab.
  window.close = function () { window.__closed = true; console.info('[shim] window.close()'); };
  window.google = { script: {
    run: runner(),
    url: { getLocation: function (cb) { cb({ parameter: Object.fromEntries(new URLSearchParams(location.search)) }); } },
  } };
})();
