// What the URL model sees. Opaque tokens (ids, signatures, tracking blobs) carry no phishing
// signal but make URL models fire: every tracking link scored ~1.0. So the model gets the
// origin and the path, with tokens collapsed, and no query or fragment.
const TOKEN = /[A-Za-z0-9_%=-]{12,}/g;

export function urlForModel(url) {
  const m = String(url).match(/^([a-z][a-z0-9+.-]*:\/\/[^/?#]+)([^?#]*)/i);
  if (!m) return url;
  const path = m[2].replace(TOKEN, (t) => (/[0-9]/.test(t) && /[A-Za-z]/.test(t) ? 'x' : t));
  return m[1].toLowerCase() + (path || '/');
}
