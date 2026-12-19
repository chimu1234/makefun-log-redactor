// Tests: kit public examples, every pattern type, overlaps and order
// interactions, false-positive guards, and random fuzz against the brief's
// three regex replacements as the reference implementation.
import { redact } from '../main.ts';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import assert from 'node:assert';

// Reference: the brief's exact patterns, applied to decoded UTF-8 text.
const reference = s => s
  .replace(/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g, '[KEY]')
  .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[EMAIL]')
  .replace(/\b(?:\d{4}[- ]?){3}\d{4}\b/g, '[CARD]');
// redact() works on latin1 text; compare through a latin1 round-trip so
// non-ASCII bytes are checked byte for byte.
const run = s => Buffer.from(redact(Buffer.from(s, 'utf8').toString('latin1')), 'latin1').toString('utf8');

let checks = 0;
function eq(input, expected) {
  checks++;
  assert.strictEqual(run(input), expected, `input: ${JSON.stringify(input)}`);
  assert.strictEqual(reference(input), expected, `reference disagrees: ${JSON.stringify(input)}`);
}

// Kit example ex1-brief (no trailing line end).
eq('user=alice@example.com token=sk_live_0123456789abcdef card=4532-1111-2222-3333 ok=200',
   'user=[EMAIL] token=[KEY] card=[CARD] ok=200');
// Kit example ex3-blank-lines: LF, CR LF, LF, unchanged.
eq('\n\r\n\n', '\n\r\n\n');
// Kit example ex2-edges, line by line.
eq('plain line, nothing to hide: user=alice id=42 ok=200',
   'plain line, nothing to hide: user=alice id=42 ok=200');
eq('key in a word: disk_usage_bytes_total=91 task_queue_depth_max=3 ask_timeout=5',
   'key in a word: di[KEY]=91 ta[KEY]=3 ask_timeout=5');
eq('short keys stay: sk_abc pk_12345678901 mfk_short SK_UPPERCASE_IS_NOT_A_KEY pk-dash-not-underscore-1234',
   'short keys stay: sk_abc pk_12345678901 mfk_short SK_UPPERCASE_IS_NOT_A_KEY pk-dash-not-underscore-1234');
eq('long key: sk_live_' + 'Ab9_-'.repeat(31) + ' end', 'long key: [KEY] end');
eq('key then email: sk_abcdefghijkl.bob@example.com and john.sk_abcdefghijklmnop@corp.com',
   'key then email: [KEY][EMAIL] and john.[KEY]@corp.com');
eq('email then card: alice@example.com4532111122223333 and bob@mail.example.co.uk',
   'email then card: [EMAIL][CARD] and [EMAIL]');
eq('tld stops at a digit: a@b.co1 x@y.com. two@@mail.com a@b@c.io first.last+tag%x@sub-1.example.museum',
   'tld stops at a digit: [EMAIL]1 [EMAIL]. two@@mail.com a@[EMAIL] [EMAIL]');
eq('not emails: @alice bob@localhost carol@10.0.0.1 dave%40example.com eve@host',
   'not emails: @alice bob@localhost carol@10.0.0.1 dave%40example.com eve@host');
eq('cards: 4532111122223333 4532-1111-2222-3333 4532 1111 2222 3333 4532-1111 2222 3333',
   'cards: [CARD] [CARD] [CARD] [CARD]');
eq('card edges: 1234 5678 9012 3456 7890 and 4532-1111-2222-3333-4444 and 1234 5678 9012 34567890',
   'card edges: [CARD] 7890 and [CARD]-4444 and 1234 [CARD]');
eq('not cards: x4532111122223333 4532111122223333ms _4532111122223333 453211112222333 45321111222233334 4532.1111.2222.3333 4532--1111-2222-3333',
   'not cards: x4532111122223333 4532111122223333ms _4532111122223333 453211112222333 45321111222233334 4532.1111.2222.3333 4532--1111-2222-3333');
eq('non-ASCII: jürgen@example.de é4532111122223333é 日本 sk_live_日本 naïve',
   'non-ASCII: jü[EMAIL] é[CARD]é 日本 sk_live_日本 naïve');
eq('crlf line: token=mfk_0123456789ab\r\n\r\nlast line without a line end: mfk_0123456789ab',
   'crlf line: token=[KEY]\r\n\r\nlast line without a line end: [KEY]');

// Extra edges: exact key length, every prefix, email domain backtracking,
// card gaps and boundaries, order interactions, untouched normal text.
eq('sk_12345678901', 'sk_12345678901');          // 11 after underscore: stays
eq('sk_123456789012', '[KEY]');                  // 12: goes
eq('pk_ABCDEFGHIJKL mfk_ABCDEFGHIJKL', '[KEY] [KEY]');
eq('a@b.com.x@y.org', '[EMAIL][EMAIL]');
eq('a@..com a@.com a@b-.com a@b.c0m a@b.co-m', '[EMAIL] a@.com [EMAIL] a@b.c0m [EMAIL]-m');
eq('x@y.zz9w q@w.e1r', '[EMAIL]9w q@w.e1r');
eq('4532-1111 2222 3333 45321111-2222-3333', '[CARD] [CARD]');
eq('the quick brown fox jumps over 13 lazy dogs at 10:30, id=42, path=/api/v1/items',
   'the quick brown fox jumps over 13 lazy dogs at 10:30, id=42, path=/api/v1/items');
eq('', '');
eq('no secrets here at all', 'no secrets here at all');

// Random fuzz vs reference: raw alphabet soup (dense in @, dots, digits).
let seed = 20261219;
const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
const alphabet = 'abskpmf01@._%+-xycodm []é_-\n\r\t"=:;/';
for (let t = 0; t < 30000; t++) {
  const n = (rnd() * 80) | 0;
  let s = '';
  for (let i = 0; i < n; i++) s += alphabet[(rnd() * alphabet.length) | 0];
  checks++;
  assert.strictEqual(run(s), reference(s), `fuzz: ${JSON.stringify(s)}`);
}
// Structured fuzz: log-like tokens, near-misses and real secrets mixed.
const tokens = ['user=', 'alice@example.com', 'sk_live_0123456789abcdef', '4532-1111-2222-3333',
  'disk_usage_bytes_total=91', 'bob@localhost', 'a@b.co1', 'two@@mail.com', '1234 5678 9012 34567890',
  'mfk_short', 'jürgen@example.de', 'é4532111122223333é', 'status=200', 'path=/api/v1/items/42',
  'first.last+tag%x@sub-1.example.museum', 'x4532111122223333', 'pk_ABCDEFGHIJKL', 'naïve', '日本',
  'a@b.com.x@y.org', 'john.sk_abcdefghijklmnop@corp.com', 'alice@example.com4532111122223333'];
for (let t = 0; t < 3000; t++) {
  const parts = [];
  const n = 1 + ((rnd() * 12) | 0);
  for (let i = 0; i < n; i++) parts.push(tokens[(rnd() * tokens.length) | 0]);
  const s = parts.join(rnd() < 0.3 ? '\r\n' : ' ');
  checks++;
  assert.strictEqual(run(s), reference(s), `structured fuzz: ${JSON.stringify(s)}`);
}

// End to end: node main.ts reads /input-style dir, writes byte-identical
// output, and a second run writes the same bytes.
const dir = mkdtempSync(join(tmpdir(), 'redactor-'));
const inDir = join(dir, 'in'), outDir = join(dir, 'out');
execFileSync('mkdir', ['-p', inDir, outDir]);
const sample = 'user=alice@example.com token=sk_live_0123456789abcdef card=4532-1111-2222-3333 ok=200\r\njürgen é 日本\nlast mfk_0123456789ab';
writeFileSync(join(inDir, 'case1.in'), sample, 'utf8');
const env = { ...process.env, MAKEFUN_INPUT_DIR: inDir, MAKEFUN_OUTPUT_DIR: outDir };
execFileSync('node', ['main.ts'], { env, cwd: new URL('..', import.meta.url).pathname });
const out1 = readFileSync(join(outDir, 'case1.out'));
assert.strictEqual(out1.toString('utf8'), reference(sample));
execFileSync('node', ['main.ts'], { env, cwd: new URL('..', import.meta.url).pathname });
assert.ok(readFileSync(join(outDir, 'case1.out')).equals(out1), 'second run differs');
checks += 2;
// Read-only output directory exits 0.
chmodSync(outDir, 0o555);
try {
  execFileSync('node', ['main.ts'], { env, cwd: new URL('..', import.meta.url).pathname });
  checks++;
} finally {
  chmodSync(outDir, 0o755);
}

console.log(`all ${checks} checks passed`);
