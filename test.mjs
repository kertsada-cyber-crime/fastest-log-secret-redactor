// Test main.ts against the brief's oracle (the three String.replace calls)
// on the public sample plus targeted edge cases. Run: node test.mjs
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const K = /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g;
const E = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const C = /\b(?:\d{4}[- ]?){3}\d{4}\b/g;
const oracle = (t) => Buffer.from(t.replace(K, '[KEY]').replace(E, '[EMAIL]').replace(C, '[CARD]'), 'utf8');

const cases = [
  'user=alice@example.com token=sk_live_AbCd1234EfGh card=4532-1111-2222-3333 ok=200',
  'disk_usage_bytes_total=91 ask_timeout=5',
  'sk_abc pk_12345678901 mfk_short SK_UPPERCASE_IS_NOT_A_KEY',
  'sk_abcdefghijkl.bob@example.com and john.sk_abcdefghijklmnop@corp.com',
  'alice@example.com4532111122223333 and bob@mail.example.co.uk',
  'a@b.co1 x@y.com. two@@mail.com a@b@c.io first.last+tag%x@sub-1.example.museum',
  '4532-1111-2222-3333-4444 and 1234 5678 9012 34567890',
  'x4532111122223333 _4532111122223333 453211112222333 45321111222233334',
  'jürgen@example.de é4532111122223333é 日本 sk_live_日本 naïve',
  'a@b.sk_abcdefghijklmnop absk_abcdefghij.mnop@x.com a@b.co.sk_abcdefghijklmnop',
  '1234 5678 9012 3456 7890',
  'line with nothing to hide\nsecond line\r\nlast line without newline: mfk_0123456789ab',
];

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'redactor-test-'));
const inDir = path.join(dir, 'in');
const outDir = path.join(dir, 'out');
fs.mkdirSync(inDir);
fs.mkdirSync(outDir);
const mainTs = path.join(path.dirname(fileURLToPath(import.meta.url)), 'main.ts');

let fails = 0;
cases.forEach((text, i) => {
  fs.writeFileSync(path.join(inDir, 't.in'), text);
  try { fs.unlinkSync(path.join(outDir, 't.out')); } catch {}
  const r = spawnSync(process.execPath, [mainTs], {
    env: { ...process.env, MAKEFUN_INPUT_DIR: inDir, MAKEFUN_OUTPUT_DIR: outDir },
    encoding: 'utf8',
  });
  if (r.status !== 0) { console.log(`case ${i}: exit ${r.status}: ${r.stderr}`); fails++; return; }
  const got = fs.readFileSync(path.join(outDir, 't.out'));
  if (!got.equals(oracle(text))) {
    console.log(`case ${i} MISMATCH\n  in:   ${JSON.stringify(text)}\n  want: ${JSON.stringify(oracle(text).toString())}\n  got:  ${JSON.stringify(got.toString())}`);
    fails++;
  }
});
fs.rmSync(dir, { recursive: true, force: true });
console.log(fails === 0 ? `OK: ${cases.length}/${cases.length} cases byte-identical to oracle` : `FAIL: ${fails} mismatches`);
process.exit(fails === 0 ? 0 : 1);
