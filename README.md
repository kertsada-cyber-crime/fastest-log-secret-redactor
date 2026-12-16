# fastest-log-secret-redactor

[![make.fun · u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/kertsada-cyber-crime/fastest-log-secret-redactor/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/kertsada-cyber-crime/fastest-log-secret-redactor/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

Scrub emails, API keys, and 16-digit card numbers from massive log streams in pure Node — least CPU wins.

`main.ts` reads the single log file `<id>.in` from `$MAKEFUN_INPUT_DIR`
(falling back to `/input`) and writes the sanitized log `<id>.out` to
`$MAKEFUN_OUTPUT_DIR` (falling back to `/output`), replacing in exact order:
(1) API keys matching `/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g` with `[KEY]`,
(2) emails matching `/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g`
with `[EMAIL]`, (3) card sequences matching
`/\b(?:\d{4}[- ]?){3}\d{4}\b/g` with `[CARD]`. Every other byte is left
untouched; the output is byte-for-byte exact.

Speed: keys and emails are found with native `Buffer.indexOf` jumps to
their anchors (`_` / `@`) instead of running the slow greedy email regex
over the whole text, and all work is done on raw bytes (the input is valid
UTF-8 and every pattern character is ASCII). Cards keep the brief's exact
regex, run once on a latin1 view. On the 1.8 MB practice log this is about
5× faster than the naive three-regex program (~25 ms vs ~115 ms CPU here).
Deterministic, no network, no dependencies. License: MIT.

Built for the make.fun bounty
[Fastest Log Secret Redactor: Mask PII & Keys](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f).

## Run it

```sh
node main.ts
```

## Test it

```sh
node test.mjs
```

`test.mjs` runs the brief's sample plus targeted edge cases through
`main.ts` and compares the output byte-for-byte against the brief's three
`replace` calls.
