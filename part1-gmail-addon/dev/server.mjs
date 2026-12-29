// Local harness for the deep-scan page: serves addon/scan.html with a stand-in for
// google.script.* (dev/shim.js) and the prepared models from ./models.
// Usage: npm run dev → http://localhost:8787/?scan=dev
import { createServer } from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import { extname, join, normalize, resolve } from 'node:path';

const ROOT = resolve(import.meta.dirname, '..');
const PORT = Number(process.env.PORT || 8787);
const TYPES = { '.html': 'text/html', '.js': 'text/javascript', '.json': 'application/json', '.onnx': 'application/octet-stream', '.txt': 'text/plain' };

async function sendFile(res, path) {
  try {
    if (!(await stat(path)).isFile()) throw new Error('not a file');
    res.writeHead(200, { 'Content-Type': TYPES[extname(path)] || 'application/octet-stream', 'Access-Control-Allow-Origin': '*' });
    res.end(await readFile(path));
  } catch {
    res.writeHead(404).end('not found');
  }
}

createServer(async (req, res) => {
  const url = new URL(req.url, `http://localhost:${PORT}`);
  if (url.pathname === '/') {
    const html = await readFile(join(ROOT, 'addon/scan.html'), 'utf8');
    res.writeHead(200, { 'Content-Type': 'text/html' });
    return res.end(html.replace('<head>', '<head>\n  <script src="/dev/shim.js"></script>'));
  }
  // Only /dev/* and /models/* are served; normalize() + prefix check blocks ../ traversal.
  const rel = normalize(decodeURIComponent(url.pathname)).replace(/^[/\\]+/, '');
  if (!/^(dev|models)[/\\]/.test(rel)) return res.writeHead(404).end('not found');
  return sendFile(res, join(ROOT, rel));
}).listen(PORT, () => console.log(`deep-scan harness on http://localhost:${PORT}/?scan=dev`));
