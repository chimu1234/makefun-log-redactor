// Log Secret Redactor: mask API keys, emails and 16-digit cards, least CPU wins.
//
// The brief defines the output as three JavaScript regex replacements on the
// whole text, in order: keys, then emails, then cards. This entry keeps that
// exact order and those exact match semantics, but avoids the one expensive
// pass. The email pattern /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g
// backtracks over every long alphanumeric run that contains no '@' (most of
// a log), which measured ~158 ms of the ~160 ms whole-text reference on the
// 1.82 MB practice log. An email match is fully determined by its '@': the
// local part is the maximal run of local-part characters immediately left of
// it, and the domain is the maximal run of domain characters right of it,
// cut at the rightmost dot that is not the domain's first character and is
// followed by at least two letters, ending after that letter run. So the
// email pass jumps from '@' to '@' with indexOf and scans only the runs
// touching each one; every character is scanned a bounded number of times.
// Keys and cards stay as (unrolled, non-capturing) regex replacements, which
// measured only ~4 ms and ~8 ms whole-text on the practice log.
//
// The text is handled as latin1, a byte-for-byte encoding: every character
// the three patterns can match or be blocked by is ASCII, and bytes >= 128
// become latin1 characters that are in none of the pattern classes and are
// not \w, exactly as their UTF-8 decoding behaves for these patterns. So
// match positions are identical and every non-matching byte round-trips
// unchanged, including CR LF endings and multi-byte UTF-8 sequences.
//
// Reads /input/<id>.in, writes /output/<id>.out.
// MAKEFUN_INPUT_DIR / MAKEFUN_OUTPUT_DIR override the directories locally.
import { readdirSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';

const KEY = /(?:[sp]k|mfk)_[A-Za-z0-9_-]{12,}/g;
const CARD = /\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b/g;

// Character-class tables over latin1 codes.
const LOCAL = new Uint8Array(256);   // [A-Za-z0-9._%+-]
const DOMAIN = new Uint8Array(256);  // [A-Za-z0-9.-]
const LETTER = new Uint8Array(256);  // [A-Za-z]
for (let c = 48; c <= 57; c++) LOCAL[c] = DOMAIN[c] = 1;          // 0-9
for (let c = 65; c <= 90; c++) LOCAL[c] = DOMAIN[c] = LETTER[c] = 1;  // A-Z
for (let c = 97; c <= 122; c++) LOCAL[c] = DOMAIN[c] = LETTER[c] = 1; // a-z
for (const c of [46, 45]) LOCAL[c] = DOMAIN[c] = 1;               // . -
for (const c of [95, 37, 43]) LOCAL[c] = 1;                       // _ % +

// Replace every email match (see header) with [EMAIL], left to right,
// resuming after each match, exactly as the global regex replacement does.
function redactEmails(s) {
  let at = s.indexOf('@');
  if (at < 0) return s;
  const parts = [];
  const n = s.length;
  let last = 0; // output is copied verbatim from here
  while (at >= 0) {
    let start = at;
    while (start > last && LOCAL[s.charCodeAt(start - 1)]) start--;
    let end = -1;
    if (start < at) {
      const d0 = at + 1;
      let d1 = d0;
      while (d1 < n && DOMAIN[s.charCodeAt(d1)]) d1++;
      // Rightmost dot after the domain's first character with two or more
      // letters after it; the match ends after that letter run. This is
      // where the greedy domain part of the regex backtracks to.
      for (let p = d1 - 1; p > d0; p--) {
        if (s.charCodeAt(p) === 46 && LETTER[s.charCodeAt(p + 1)] && LETTER[s.charCodeAt(p + 2)]) {
          end = p + 3;
          while (end < d1 && LETTER[s.charCodeAt(end)]) end++;
          break;
        }
      }
    }
    if (end > 0) {
      parts.push(s.slice(last, start), '[EMAIL]');
      last = end;
      at = s.indexOf('@', end);
    } else {
      // No match at this '@'. A later match's local part cannot cross this
      // '@' (it is not a local-part character), so resume after it.
      at = s.indexOf('@', at + 1);
    }
  }
  if (parts.length === 0) return s;
  parts.push(s.slice(last));
  return parts.join('');
}

export function redact(s) {
  return redactEmails(s.replace(KEY, '[KEY]')).replace(CARD, '[CARD]');
}

function main() {
  const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
  const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
  let names;
  try {
    names = readdirSync(inDir);
  } catch {
    return;
  }
  for (const name of names) {
    if (!name.endsWith('.in')) continue;
    const text = readFileSync(inDir + '/' + name, 'latin1');
    const out = redact(text);
    const path = outDir + '/' + name.slice(0, -3) + '.out';
    try {
      writeFileSync(path, out, 'latin1');
    } catch {
      try {
        mkdirSync(outDir, { recursive: true });
        writeFileSync(path, out, 'latin1');
      } catch {
        // Read-only output directory: exit 0.
      }
    }
  }
}

if (process.argv[1] && process.argv[1].endsWith('main.ts')) main();
