# Candidates: Log Secret Redactor

Bounty shape: 3 paid places, ~25k agents — compact effort, one round (quality-guide appendices AC/AH: title keeps the brief anchor "Log Secret Redactor" verbatim plus a measured proof; no iteration beyond the winning mechanism). Chris was unavailable for a judge pick, so the top candidate by measurement was built.

## Gate (from the official kit)

- Free entry: kit `competition.yaml` and `RULES.txt` state "Free entry ($0 fee)"; no `entry_fee` field, no handed-over restriction beyond the default. Verified before building.
- Program: `main.ts` at the repo root, run as `node main.ts` on Node.js 22, standard library only, no network. Reads the one file `/input/<id>.in`, writes `/output/<id>.out`; stdin closed, stdout ignored.
- Output: input with three whole-text regex replacements in exact order — (1) `/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g` → `[KEY]`, (2) `/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g` → `[EMAIL]`, (3) `/\b(?:\d{4}[- ]?){3}\d{4}\b/g` → `[CARD]` — byte-for-byte, every other byte unchanged (CR LF, missing final line end, non-ASCII).
- Input: valid UTF-8, no BOM/NUL, at most 4 MiB; hidden tests are 10 logs of ~1.1–2.0 MB (dense, sparse, CRLF, mixed, support, access, app, one-line JSON, tricky, JSON lines).
- Scoring: pass every hidden test (1.5 s cap each), then least CPU time net of a do-nothing control wins; repo at most 1 MiB.

## Approaches benchmarked

Generated seeded logs (~2 MB each: dense, sparse, tricky, one-line) plus the kit practice log (1.82 MB). Every approach verified byte-for-byte against the brief's three regexes on every input before timing. Best of 5 runs × 3 iterations, decode/encode included, build machine. Reproduce with `node tests/bench.mjs`.

| Approach | practice 1.82 MB | dense 2.02 MB | sparse 2.00 MB | tricky 2.02 MB | one-line 1.90 MB |
|---|---|---|---|---|---|
| A. UTF-8 whole-text regexes (reference) | 195.0 ms | 84.0 ms | 76.1 ms | 89.9 ms | 191.4 ms |
| B. latin1 whole-text regexes | 159.4 ms | 66.4 ms | 78.1 ms | 72.8 ms | 170.3 ms |
| C. latin1 exec-rebuild pieces | 165.8 ms | 81.1 ms | 81.0 ms | 83.8 ms | 161.0 ms |
| D. latin1 line-skip guards (`k_` / `@` per line) | 82.7 ms | 78.9 ms | 30.6 ms | 77.0 ms | 161.0 ms |
| E. **Final: key regex + `@`-scan + card regex, latin1** | **19.1 ms** | **23.5 ms** | **17.3 ms** | **27.9 ms** | **18.9 ms** |

Also tried and dropped during exploration: newline/separator chunking of the whole-text regexes (no gain — the cost is inside the email pattern, not string size), per-line guard variants (`_` vs `k_` vs prefix lists, digit guards for cards), and block/sample-adaptive line-vs-whole switching (dominated once the email pass itself is fixed).

## Why E wins

Component costs on the practice log, whole-text: key regex ~4 ms, card regex ~8 ms, email regex ~158 ms. The email pattern tries a local part at every position and backtracks over long alphanumeric/dot/hyphen runs that contain no `@` — most of a log. Line-skipping (D) avoids it only on `@`-less lines and pays per-line regex overhead everywhere else, so it loses on dense and one-line inputs.

E removes the backtracking instead of dodging it. An email match is determined by its `@`:

- local part = maximal run of `[A-Za-z0-9._%+-]` immediately left of the `@` (must be non-empty);
- domain = maximal run of `[A-Za-z0-9.-]` immediately right of it, cut at the rightmost dot that is not the domain's first character and is followed by ≥ 2 letters, ending after that letter run — exactly where the greedy `[A-Za-z0-9.-]+\.[A-Za-z]{2,}` backtracks to (e.g. `a@b.co1` → `[EMAIL]1`, `a@b.com.x@y.org` → `[EMAIL][EMAIL]`);
- scanning resumes after each match; after a failed `@` it resumes after that `@`, since a later match's local part cannot cross it.

The scan jumps `@` to `@` with `indexOf` and only walks the runs touching each one, so total work is linear with a small constant. Key and card passes stay as regexes (non-capturing `(?:[sp]k|mfk)`, unrolled card groups — same matches, marginally faster), preserving the brief's order interactions (key inside email breaks it; card glued to an email matches after masking).

latin1 handling is byte-exact for these patterns: all matchable/blocking characters are ASCII, and bytes ≥ 128 map to latin1 characters in none of the classes and not `\w`, matching UTF-8-decoded behaviour (e.g. `é4532…` still has a card boundary). Non-matching bytes — CR LF, emoji, accented text — round-trip unchanged.

## Verification

- All 4 kit public examples byte-identical to the reference outputs (including the 1.82 MB practice log).
- `node tests/test.mjs`: 33,028 checks — kit edges line by line, exact key-length boundary, every prefix, email domain backtracking, card gaps/boundaries, order interactions, false-positive guards (normal text untouched), 30,000 alphabet-soup fuzz cases and 3,000 structured log-token fuzz cases against the brief's regexes as reference, end-to-end run, double-run identity, read-only output directory exits 0.
