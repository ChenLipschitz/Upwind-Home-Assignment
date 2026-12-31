// Downloads the two models from Hugging Face at pinned commits and checks every file against
// models.sha256. The one source of model weights: the Docker build runs it, and so do local tests.
//
//   node fetch-models.mjs [<models-dir>]      (default: ../models)
//
// Files already present with the right hash are kept, so it is a no-op offline once fetched.
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const OUT = process.argv[2] || join(HERE, '..', 'models');

export const SOURCES = {
  // Email text: bert-small fine-tuned on phishing email (int8 ONNX).
  'onnx-community/bert-small-phishing-ONNX': 'cfe22cf93103a4ed9c6cf18fc4d2d0b6aa734dc0',
  // URLs: DistilRoBERTa fine-tuned on phishing URLs (int8 ONNX). Chosen with benchmark/ (see its README).
  'Project-Bastion/url-phishing-classifier': 'bf505267838077edcfacf158518319f77fefe43a',
};

const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');
const expected = readFileSync(join(HERE, 'models.sha256'), 'utf8').trim().split('\n').map((line) => {
  const [hash, path] = line.trim().split(/\s+/);
  return { hash, path };
});

let failed = false;
for (const { hash, path } of expected) {
  const repo = Object.keys(SOURCES).find((r) => path.startsWith(`${r}/`));
  if (!repo) throw new Error(`${path}: no pinned source in fetch-models.mjs`);
  const dest = join(OUT, path);
  if (existsSync(dest) && sha256(readFileSync(dest)) === hash) continue;
  const url = `https://huggingface.co/${repo}/resolve/${SOURCES[repo]}/${path.slice(repo.length + 1)}`;
  const res = await fetch(url);
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  const body = Buffer.from(await res.arrayBuffer());
  if (sha256(body) !== hash) {
    console.error(`${path}: SHA-256 mismatch, not saved`);
    failed = true;
    continue;
  }
  mkdirSync(dirname(dest), { recursive: true });
  writeFileSync(dest, body);
  console.log(`fetched ${path} (${(body.length / 1e6).toFixed(1)} MB)`);
}
if (failed) process.exit(1);
console.log(`models OK in ${OUT}`);
