# Log Secret Redactor: @-Scan Redacts 1.82 MB Practice Log in 19 ms

[![Bounty](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![Rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/chimu1234/makefun-log-redactor/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![Reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/chimu1234/makefun-log-redactor/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

Entry for the make.fun bounty [Fastest Log Secret Redactor: Mask PII & Keys](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f): scrub API keys (`sk_`/`pk_`/`mfk_` + 12 or more characters), email addresses and 16-digit card numbers from log text in pure Node, in that exact order, every other byte untouched; least CPU wins. Free entry ($0 fee, verified in the official kit), $2 across 3 places, deadline December 20, 2026, 14:00 Beijing time.

## How it works

The brief defines the output as three whole-text regex replacements in order — keys, then emails on the result, then cards. Profiling the kit practice log showed the email pattern is nearly the whole cost: it backtracks over every long alphanumeric run that contains no `@`, which is most of a log (~158 ms of the ~160 ms whole-text run on the 1.82 MB practice log, against ~4 ms for keys and ~8 ms for cards).

So `main.ts` keeps the key and card passes as regex replacements (non-capturing, unrolled) and replaces only the email pass with an exact `@`-scan: an email match is determined by its `@` — the local part is the maximal run of local-part characters immediately left of it, the domain is the maximal run of domain characters right of it, cut at the rightmost dot that is not the domain's first character and is followed by at least two letters, ending after that letter run (where the greedy regex backtracks to). The scan jumps from `@` to `@` with `indexOf` and touches only the runs around each one, resuming after each match exactly as the global regex does. Order interactions are preserved: a key inside an email is masked first and breaks the email, and a card glued to an email becomes a card once the email is `[EMAIL]`.

The text is handled as latin1, a byte-for-byte encoding: every character the patterns can match or be blocked by is ASCII, and bytes ≥ 128 become latin1 characters in none of the pattern classes and not `\w`, exactly as their UTF-8 decoding behaves for these patterns — so match positions are identical and CR LF endings and multi-byte UTF-8 sequences round-trip unchanged.

Measured on the build machine (best of repeated runs, decode and encode included; full table in [candidates.md](candidates.md)): the 1.82 MB kit practice log redacts in 19 ms (95 MB/s), against 195 ms for the reference three-regex UTF-8 program and 83 ms for the best line-skipping variant; generated dense/sparse/tricky/one-line logs of ~2 MB take 17–28 ms. All four kit public examples match the reference outputs byte for byte, and 33,028 test checks (kit edges, overlaps, false-positive guards, random and structured fuzz against the brief's regexes) pass.

## Run

```sh
node main.ts           # reads /input/<id>.in, writes /output/<id>.out
node tests/test.mjs    # kit examples, edges, fuzz vs the brief's regexes
node tests/bench.mjs   # candidate benchmark on generated ~2 MB logs
```

`MAKEFUN_INPUT_DIR` / `MAKEFUN_OUTPUT_DIR` override the input/output directories for local runs. A read-only output directory exits 0. Node.js standard library only, no network, no dependencies.

## License

MIT — see [LICENSE](LICENSE).
