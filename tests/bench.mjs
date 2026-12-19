// Candidate benchmark: generated large logs (dense / sparse / tricky /
// one-line, ~2 MB each, seeded) plus the kit practice log when kitwork/ is
// present locally. Every approach is verified byte-for-byte against the
// brief's three regex replacements before it is timed. Best of 5 runs of
// 3 iterations, decode and encode included.
import { readFileSync, existsSync } from 'node:fs';
import { redact } from '../main.ts';

let seed = 987654321;
const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
const pick = a => a[(rnd() * a.length) | 0];
const chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
const word = n => Array.from({ length: n }, () => chars[(rnd() * chars.length) | 0]).join('');
const d4 = () => 1000 + ((rnd() * 9000) | 0);
function gen(kind, target) {
  const lines = [];
  let size = 0;
  while (size < target) {
    const r = rnd();
    let line;
    if (kind === 'sparse' && r < 0.85) line = `2026-12-19T10:00:0${(rnd() * 10) | 0}Z INFO worker-${(rnd() * 64) | 0} request_id=${word(16)} path=/api/v1/items/${(rnd() * 1e6) | 0} status=200 ms=${(rnd() * 900) | 0} bytes=${(rnd() * 50000) | 0} cache=hit region=eu-west disk_usage_bytes_total=${(rnd() * 1e9) | 0}`;
    else if (r < 0.3) line = `user=${word(8)}.${word(5)}+tag${(rnd() * 99) | 0}@sub-${(rnd() * 9) | 0}.example-${word(4)}.com token=${pick(['sk_', 'pk_', 'mfk_'])}${word(24)}_${word(8)}-x card=${d4()}-${d4()} ${d4()}-${d4()} ok=200`;
    else if (r < 0.5) line = `{"ts":"2026-12-19","level":"warn","msg":"login ${word(6)}@mail.example.org failed","key":"sk_live_${word(32)}","pan":"${d4()} ${d4()} ${d4()} ${d4()}","note":"jurgen é 日本 naïve"}`;
    else if (r < 0.7) line = `near miss sk_short SK_${word(20)} bob@localhost a@b.c id=${(rnd() * 1e15) | 0} uuid=${word(8)}-${word(4)}-${word(4)} phone=555-01${(rnd() * 90 + 10) | 0} disk_usage_bytes_total=91 task_queue_depth_max=3`;
    else if (kind === 'tricky') line = pick([
      `john.sk_${word(16)}@corp.com alice@example.com${d4()}${d4()}${d4()}${d4()} a@b.co1 two@@mail.com`,
      `x${d4()}${d4()}${d4()}${d4()} é${d4()}-${d4()}-${d4()}-${d4()}é 1234 5678 9012 34567890`,
      `disk_usage_bytes_total=${(rnd() * 1e9) | 0} mfk_${word(12)} pk_${word(11)} first.last+tag%x@sub-1.example.museum`]);
    else line = `GET /search?q=${word(10)}&email=${word(7)}@example.net&k=pk_${word(20)} HTTP/1.1 200 ${(rnd() * 50000) | 0} "Mozilla/5.0" ref=https://example.com/a.b-c_d`;
    lines.push(line);
    size += line.length + 1;
  }
  return Buffer.from(lines.join('\n') + '\n', 'utf8');
}

const inputs = {};
const practicePath = new URL('../kitwork/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f-kit/examples/input/p1-practice.in', import.meta.url);
if (existsSync(practicePath)) inputs.practice = readFileSync(practicePath);
inputs.dense = gen('dense', 2e6);
inputs.sparse = gen('sparse', 2e6);
inputs.tricky = gen('tricky', 2e6);
inputs.oneLine = Buffer.from(JSON.stringify((inputs.practice || inputs.dense).toString('utf8').split('\n')));

const K0 = /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g, E0 = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, C0 = /\b(?:\d{4}[- ]?){3}\d{4}\b/g;
const K1 = /(?:[sp]k|mfk)_[A-Za-z0-9_-]{12,}/g, C1 = /\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b/g;
const reference = buf => Buffer.from(buf.toString('utf8').replace(K0, '[KEY]').replace(E0, '[EMAIL]').replace(C0, '[CARD]'), 'utf8');

const approaches = {
  'A utf8 whole-text regexes (reference)': buf =>
    Buffer.from(buf.toString('utf8').replace(K0, '[KEY]').replace(E0, '[EMAIL]').replace(C0, '[CARD]'), 'utf8'),
  'B latin1 whole-text regexes': buf =>
    Buffer.from(buf.toString('latin1').replace(K1, '[KEY]').replace(E0, '[EMAIL]').replace(C1, '[CARD]'), 'latin1'),
  'C latin1 exec-rebuild': buf => {
    let s = buf.toString('latin1');
    for (const [re, tag] of [[K1, '[KEY]'], [E0, '[EMAIL]'], [C1, '[CARD]']]) {
      re.lastIndex = 0;
      const parts = [];
      let last = 0, m;
      while ((m = re.exec(s))) { parts.push(s.slice(last, m.index), tag); last = m.index + m[0].length; }
      parts.push(s.slice(last));
      s = parts.join('');
    }
    return Buffer.from(s, 'latin1');
  },
  'D latin1 line-skip guards': buf => {
    const lines = buf.toString('latin1').split('\n');
    for (let i = 0; i < lines.length; i++) {
      let l = lines[i];
      if (l.includes('k_')) l = l.replace(K1, '[KEY]');
      if (l.includes('@')) l = l.replace(E0, '[EMAIL]');
      lines[i] = l.replace(C1, '[CARD]');
    }
    return Buffer.from(lines.join('\n'), 'latin1');
  },
  'E final: key regex + @-scan + card regex': buf =>
    Buffer.from(redact(buf.toString('latin1')), 'latin1'),
};

for (const [name, buf] of Object.entries(inputs)) {
  const want = reference(buf);
  console.log(`\n== ${name} ${(buf.length / 1e6).toFixed(2)} MB ==`);
  for (const [an, fn] of Object.entries(approaches)) {
    const ok = fn(buf).equals(want);
    fn(buf);
    let best = Infinity;
    for (let r = 0; r < 5; r++) {
      const t0 = process.hrtime.bigint();
      for (let i = 0; i < 3; i++) fn(buf);
      best = Math.min(best, Number(process.hrtime.bigint() - t0) / 1e6 / 3);
    }
    console.log(`${an.padEnd(42)} ${ok ? 'OK ' : 'BAD'} ${best.toFixed(1).padStart(7)} ms  ${(buf.length / 1e6 / (best / 1000)).toFixed(0)} MB/s`);
  }
}
