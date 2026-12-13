# Changelog

All notable changes to JS Secret Hunter. Versions before 1.6.0 are
summarized from their release notes and the README of the time; no
dates are listed because the early history was not preserved with
reliable per-version dates. The tool is standard-library only in
every version below.

## 1.6.0 — quality and measured accuracy

- **Benchmark corpus** (`benchmarks/cases.py`,
  `benchmarks/run_benchmarks.py`, [BENCHMARKS.md](BENCHMARKS.md)):
  80 synthetic known-answer cases (vendor formats, checksum
  valid/invalid, innocent high-entropy values such as hashes, UUIDs
  and SRI, misleading variable names, placeholders, known-miss
  shapes) with TP/FP/FN/TN, precision, recall and F1 overall and per
  category, plus the confidence-tier breakdown of the errors.
  Measured: TP=38 FP=15 FN=5 TN=22, precision 0.717, recall 0.884;
  acting only on `confirmed`+`likely` gives precision 0.872 at
  recall 0.791. BENCHMARKS.md states the limits of the measurement
  plainly (synthetic, small, maintainer-authored).
- **Unified confidence tier**: every finding now also carries
  `confidence_tier` (`confirmed` / `likely` / `needs-review`) and a
  short `confidence_reason`, derived from the existing
  high/medium/low confidence plus checksum verdict, JWT expiry and
  entropy context signal. Present in JSON (additive; `schema_version`
  stays 1), HTML (shown per row, with a tier filter), SARIF
  (result properties) and the terminal report. The legacy
  `confidence` field, fingerprints, baseline matching and redaction
  are unchanged. `confirmed` means the format is confirmed — never
  that a credential was verified live.
- **Publishable-key false positive fixed**: Stripe `pk_live_` /
  `pk_test_` values (public by design) no longer trip the entropy
  detector or generic assignments. Found by the new benchmark.
- **Adjustable, validated resource limits**: `scan` gains
  `--max-bytes` (per-response cap, default 2,000,000) and `--timeout`
  (per-request, default 15s, max 120s); `scan-git-history` and
  `scan-staged` gain `--timeout` (per git invocation, default 120s,
  max 600s). `timeout` and scan `max_bytes` are also config-file
  keys. File-count/size limits now have hard ceilings
  (100,000 files / 100,000,000 bytes) enforced on CLI flags, not
  just in config files. Baseline files over 10 MB are refused.
  Staged blobs are size-checked before being read into memory.
- **Edge-case tests**: empty/whitespace inputs, oversize and
  exact-limit files, file-count truncation, very long lines, binary
  files, control characters, corrupt source maps, invalid baselines
  and configs, resource-limit validation, and benchmark
  false-positive guards.
- README now opens with when to use / when not to use the tool, a
  quick start, a CI example, responsible-use guidance, resource
  limits and an honest architecture summary.

## 1.5.0 — contextual scoring, expiring baselines, HTML, config

- **Contextual entropy scoring**: the name a high-entropy value is
  assigned to adjusts severity/confidence within fixed bounds
  (secret-like name raises, innocent name lowers but never
  suppresses, innocent signal wins ties; integrity/etag excluded).
  Names are word-split so `latestValue`/`monkey` do not trip
  substring signals. Findings carry `context_signal`.
- **Baseline v2 (breaking)**: writing a baseline now requires
  `--baseline-reason` and `--baseline-expires` (at most 366 days
  out), recorded on every entry. Expired entries suppress nothing,
  findings resurface, and expired entries are reported for renewal
  or pruning. Legacy v1 baselines still load and suppress but are
  counted and reported on every run; a v2 entry missing reason or
  expiry is rejected. Migration is one rewrite with the new flags.
- **Interactive HTML report**: single self-contained file, inline
  CSS/JS, no external resources, filterable by severity and
  confidence with free-text search; all values HTML-escaped.
- **TOML config file** (`--config FILE`, never auto-discovered,
  Python 3.11+): common options under one `[jshunter]` table,
  strictly validated (unknown keys, wrong types, out-of-range
  values and inapplicable keys are errors). CLI flags override the
  config. Target, `--i-am-authorized`, `--write-baseline` and
  `install-hook` are deliberately not configurable.
- JSON reports carry `schema_version` (1) and `tool_version`.

## 1.4.0 — git history, pre-commit hook, entropy threshold

- **Git history scan** (`scan-git-history`): scans added lines of
  commit patches in a local repository, reporting the introducing
  commit, path and line, always redacted. Bounded by
  `--max-commits` (default 100, max 5000) and `--max-patch-bytes`
  (default 1 MB, truncation reported). Merge diffs and binary files
  are not scanned; only `HEAD` history unless `--all`.
- **Pre-commit hook** (`install-hook`, explicit only, never
  automatic; refuses to overwrite an existing hook without
  `--force`) running `scan-staged`, which reads blobs from the git
  index — exactly what would be committed.
- **`--check-baseline` CI mode**: exit 1 only on findings new
  relative to the baseline, with new/suppressed/stale counts.
- **`--entropy-threshold BITS`** (3.0–6.0) tunes the generic
  high-entropy detector on every scan command; vendor patterns and
  the generic-assignment filter are unaffected, out-of-range values
  are rejected.

## 1.3.0 — local scan, checksum verification, baseline, CI/SARIF

- **Local scan** (`scan-local PATH...`): files/directories on disk,
  no network, bounded by `--max-files` (default 500) and
  `--max-bytes` per file (default 2 MB); vendored/VCS/hidden
  directories pruned, symlinks not followed, binary/oversize files
  skipped and counted, paths reported relative to the scanned root.
  Local `.map` files contribute their `sourcesContent` originals.
- **GitHub checksum verification**: classic tokens
  (`ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`) carry a documented CRC32
  checksum; findings report `checksum valid` (confidence high) or
  `checksum invalid` (confidence low, likely a fixture). Never
  suppressed either way; other vendors' formats are not
  checksum-verified and no algorithm is guessed for them.
- **Baseline / allowlist** (v1 format): `--write-baseline` records
  truncated SHA-256 fingerprints plus type/source/line/severity —
  never the secret — and `--baseline` suppresses matches with a
  suppressed count. Matching is fingerprint+type+source.
- **CI gate** (`--fail-on <severity>`) and **SARIF 2.1.0 export**
  (`--sarif FILE`) with redacted messages, no source snippets, and
  the finding fingerprint as a `partialFingerprints` value.
- Exit codes settled: 0 = clean/pass, 1 = CI gate tripped or
  fetch/report-write failure, 2 = usage/authorization/baseline
  error.

## 1.2.0 — entropy detector, more patterns, source maps, confidence

- **Generic high-entropy detection**: quoted token-shaped strings
  flagged even without a vendor format, with exclusions for hex
  hashes, UUIDs, URLs/domains, data URIs, SRI hashes, file names
  and placeholders. Heuristic only; confidence capped at medium.
- **More vendor patterns**, including Stripe restricted keys,
  GitHub App and fine-grained tokens, Google OAuth client secrets,
  AI provider keys, database URIs and cloud bucket URLs.
- **Source maps**: same-origin `sourceMappingURL` maps (including
  inline `data:` maps) are unpacked and their `sourcesContent`
  originals scanned; cross-origin maps and off-origin redirects are
  discarded. Maps without `sourcesContent` contribute nothing.
- **Confidence on every finding** (`high`/`medium`/`low`), with the
  exposure score weighting penalties by confidence; JWT `exp`
  decoding (expired tokens drop to low severity, no other claims
  read, signature not verified).

## 1.1.0 — severity ranking and redirect-origin checks

- Findings sorted and reported by real severity order
  (critical → info), with deduplication of the same value matched by
  several patterns (reported once under the most specific pattern,
  with an `occurrences` count).
- Redirects that leave the target origin are not followed into the
  scan: a page, script or source map that redirects off-origin is
  discarded rather than processed, keeping the scan inside the
  authorized origin.
- Redacted reporting throughout: a short prefix and length, never
  the full secret.
