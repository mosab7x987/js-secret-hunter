![cover](assets/cover.webp)

![JS Secret Hunter](assets/banner.svg)

# 🕵️ JS Secret Hunter

![tests](https://github.com/mosab7x987/js-secret-hunter/actions/workflows/tests.yml/badge.svg) ![license](https://img.shields.io/badge/license-MIT-green) ![python](https://img.shields.io/badge/python-3.10%2B-blue) ![deps](https://img.shields.io/badge/dependencies-zero-brightgreen)

Authorized scanner that downloads a site's JavaScript and hunts exposed
secrets, tokens and internal API endpoints — then reports them **redacted**,
severity-ranked and scored. Built for bug bounty hunters and defenders who
want to know what their front end is leaking before someone else does.

## Features

- **37 patterns + 1 entropy detector**: cloud keys, payment keys
  (incl. Stripe restricted live/test), GitHub tokens (classic, OAuth, App
  `ghu_`/`ghs_`/`ghr_` and fine-grained `github_pat_`), Google API keys and OAuth client secrets
  (`GOCSPX-`), Slack/Discord tokens and webhooks, JWTs, private keys,
  database URIs, AI provider keys, cloud bucket URLs and internal API
  endpoints.
- **Same-origin crawler**: fetches the page, inline scripts and same-origin
  JS assets with hard bounds on file count and size. Redirects that leave the target origin are not followed into the scan.
- **Local scan** (`scan-local PATH...`): scan files/directories on disk with
  no network - JS/TS/JSON/HTML/`.map` files under a directory, bounded by
  `--max-files` (default 500) and `--max-bytes` per file (default 2 MB).
  `node_modules`, `.git`, other VCS/cache and hidden directories are pruned
  by default (`--include-vendored` to scan them), symlinks inside the tree
  are not followed, binary/oversize files are skipped and counted, and
  results use paths relative to the scanned root. A file named explicitly
  is scanned whatever its extension. Local `.map` files contribute their
  `sourcesContent` originals, like fetched ones. `sourceMappingURL`
  comments in local JS are not followed - scan the directory and the map
  is picked up as its own file.
- **GitHub checksum verification**: classic GitHub tokens
  (`ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_` + 36 base62 chars) carry a documented
  CRC32 checksum in their last 6 characters. Findings report
  `checksum valid` (confidence high) or `checksum invalid` (confidence
  dropped to low - almost certainly an example/fixture, since a random
  suffix verifies with probability ~1/62^6). The finding is never
  suppressed either way, and a valid checksum only proves the shape is
  right, not that the token is live. Other formats (Stripe, npm, Slack,
  fine-grained `github_pat_`, ...) are **not** checksum-verified - no
  algorithm is guessed for them, so no verdict there means nothing.
- **Git history scan** (`scan-git-history [PATH]`, v1.4.0): scans the
  *added* lines of commit patches (`git log -p`) in a local repository,
  so a secret is reported at the commit that introduced it - with file
  path, new-file line number and abbreviated commit hash, always
  redacted - even if it was deleted later. Bounded by `--max-commits`
  (default 100, max 5000, newest first) and `--max-patch-bytes` per
  commit (default 1 MB; larger patches are truncated and the
  truncation is reported, never silent). All file types are scanned,
  not just JS. Limits: only `HEAD` history unless `--all` is given;
  merge commits produce no patch and are not diffed; binary files have
  no patch and are skipped; a secret that only appears on removed
  lines within the scanned range (added before it) is missed. Reports,
  baselines, `--fail-on`, `--check-baseline` and SARIF all work as for
  other scans; the commit hash is included in terminal/JSON/SARIF
  output.
- **Pre-commit hook** (`install-hook [PATH]`, v1.4.0): installed
  **only** by this explicit command - never automatically. It writes
  an executable `.git/hooks/pre-commit` that runs
  `python3 -m jshunter scan-staged --fail-on high` (severity and
  invocation configurable via `--fail-on`/`--command`; jshunter must be
  importable/runnable from the repository). `scan-staged` reads blobs
  from the git index, so it scans exactly what would be committed, not
  the working tree; binary/oversize staged files are skipped and
  counted. An existing hook is **never overwritten** without explicit
  `--force`. If `core.hooksPath` is configured, git looks there
  instead of `.git/hooks` and the installer warns that the hook will
  not run until that is resolved. Remove the file to uninstall;
  `git commit --no-verify` bypasses it once - it is a safety net, not
  a guarantee.
- **Baseline / allowlist with expiry and reason** (v1.5.0):
  `--write-baseline FILE --baseline-reason "..." --baseline-expires
  YYYY-MM-DD` records current findings (truncated SHA-256 fingerprint +
  type/source/line/severity, never the secret, not even redacted) with
  the reason and expiry on **every entry**; both flags are mandatory and
  the expiry may be at most 366 days out, so an allowlist cannot quietly
  become permanent. Later runs with `--baseline FILE` suppress matches
  and report a suppressed count. An entry suppresses through its expiry
  date inclusive (UTC); after that it suppresses nothing, the finding
  resurfaces, and the expired entry is reported (terminal note, JSON
  `baseline_expired_entries`, HTML section) for deliberate renewal or
  pruning - `--check-baseline` fails on the resurfaced finding like any
  new one. Matching is on fingerprint+type+source, so the same value in
  another file still surfaces and renaming a file resurfaces its
  findings, while line shifts do not. **Migration:** legacy v1 baseline
  files (no reason/expiry) still load and suppress, but are counted and
  reported as legacy on every run; rewrite once with the flags above to
  get a v2 file. A v2 entry missing its reason or expiry is rejected.
  Caveat: a hash of a low-entropy password can be brute-forced by
  anyone who can read the baseline - treat it as sensitive, keep it
  outside the scanned tree (or it gets scanned as JSON), and rotate real
  secrets instead of baselining them where possible.
- **CI gate**: `--fail-on <severity>` exits 1 when any kept finding (after
  baseline suppression) is at that severity or higher.
  `--check-baseline FILE` (v1.4.0) is the baseline-aware CI mode: known
  findings are suppressed and the run exits 1 **only if new findings
  remain** (any severity, or at/above `--fail-on` when given), with a
  `Baseline check: N new, M known (suppressed), K stale baseline
  entries` summary (also in JSON as `baseline_check`). Stale entries -
  baselined findings that no longer occur - are reported so the
  baseline can be pruned, but do not fail the run. Exit codes: 0 =
  clean/pass, 1 = a CI gate tripped or fetch/report-write failure,
  2 = usage/authorization/baseline/repository error.
- **SARIF 2.1.0 export** (`--sarif FILE`): rules for every pattern plus the
  entropy detector, level mapped from severity (critical/high = error,
  medium = warning, low/info = note), line locations with **no source
  snippet**, redacted messages only, and the finding fingerprint as a
  `partialFingerprints` value for tracking across runs.
- **Generic high-entropy detection with contextual scoring** (v1.5.0):
  quoted, token-shaped strings with high Shannon entropy are flagged
  even without a vendor format or an obvious variable name, with
  exclusions for hex hashes, UUIDs, URLs, domains, data URIs,
  SRI/integrity hashes, file names and placeholders. The name the value
  is assigned to (or the object key / header label right before it - not
  comments or earlier statements) then adjusts the finding within fixed
  bounds: a secret-like name (`signingKey`, `access_token`, `x-api-key`,
  ...) raises it to high severity and medium confidence; an innocent
  name (`contentHash`, `checksum`, `uuid`, `exampleToken`, `testFixture`,
  `publicKey`, ...) lowers it to low severity and low confidence but
  still reports it - downgraded, never suppressed, and the innocent
  signal wins when both appear (`passwordHash`). Names are split into
  words first, so `latestValue` does not trip "test" and `monkey` does
  not trip "key". The only context that still excludes outright is
  integrity/etag (public by design). Every entropy finding carries a
  `context_signal` field (`secret-name` / `innocent-name` / `neutral`).
  It remains a heuristic - confidence is capped at medium, never high -
  and only sees quoted strings, so unquoted or split/concatenated
  secrets are missed; a misleading variable name will mislead the
  scoring in the direction it suggests. Generic `api_key`/`secret`/`password` assignments must also pass
  an entropy check and a placeholder denylist. The detector's threshold
  is tunable with `--entropy-threshold BITS` (v1.4.0; 3.0-6.0
  bits/char, default 4.5, or 4.3 for strings of 40+ chars; a supplied
  value replaces both defaults on every scan command). Lower catches
  more, including more false positives (IDs and hashes that slip the
  exclusions); higher misses shorter/weaker-looking secrets. Vendor
  patterns and the generic-assignment filter are unaffected, and
  out-of-range values are rejected rather than silently used.
- **Confidence on every finding** (`high`/`medium`/`low`): distinctive
  vendor formats are high, exposure indicators (buckets, endpoints,
  Firebase URLs) and assignment heuristics medium/low, the entropy
  detector low/medium. The exposure score weights penalties by confidence.
- **JWT expiry decoding**: a hard-coded JWT's `exp` claim is decoded and
  reported (expired tokens drop to low severity). No other claims are read
  or shown, and the signature is not verified - an unexpired-looking token
  still needs manual confirmation.
- **Source maps**: `sourceMappingURL` comments are followed to
  **same-origin** `.map` files (redirects off-origin are discarded, as for
  scripts) and the embedded `sourcesContent` originals are scanned too;
  inline `data:` maps are decoded locally. Maps without `sourcesContent`
  contribute nothing - the raw `mappings` blob is not scanned. Opt out
  with `--no-source-maps`.
- **Deduplication**: the same value matched by several patterns (e.g. an
  Anthropic key also matching the OpenAI shape) is reported once under the
  most specific pattern, with an `occurrences` count for repeats. The same
  value in different files is still reported per file, since each location
  needs cleaning.
- **Redacted by design**: reports show only a short prefix and length, never
  the full secret.
- **TOML config file** (`--config FILE`, v1.5.0): common options
  (`fail_on`, `entropy_threshold`, `max_files`, `max_bytes`,
  `max_commits`, `max_patch_bytes`, `include_vendored`, `source_maps`,
  report paths, `baseline`/`check_baseline`) under one `[jshunter]`
  table - see `examples/jshunter.toml`. Strictly validated: unknown
  keys/tables, wrong types, out-of-range values and keys that do not
  apply to the command are all errors, never silently ignored.
  Command-line flags override the config, which overrides the defaults.
  The file is only loaded when explicitly named - never auto-discovered,
  so a config inside a scanned repo cannot change the scan - and the
  target, `--i-am-authorized`, `--write-baseline` (with its
  reason/expiry) and `install-hook` are deliberately not configurable.
  Needs Python 3.11+ (standard-library `tomllib`); everything else still
  runs on 3.10.
- **Exposure score 0-100 with grade A-F**, terminal summary, JSON
  (with a `schema_version` field, currently `1`, bumped only on
  incompatible shape changes, plus `tool_version`), SARIF and a dark
  **interactive HTML report**: one self-contained file with inline
  CSS/JS and no external resources, filterable by severity and
  confidence with free-text search. All values are HTML-escaped and
  secrets appear only redacted, as in every other format.
- **Zero dependencies**: Python 3.10+ standard library only.

## Quick start

```bash
git clone https://github.com/mosab7x987/js-secret-hunter.git
cd js-secret-hunter

# Offline demo with planted FAKE secrets (no network, no authorization needed)
python -m jshunter demo

# Scan a site you own or are authorized to test
python -m jshunter scan https://example.com --i-am-authorized \
    --json report.json --html report.html

# Scan a local build directory (no network), SARIF out, fail CI on high+
python -m jshunter scan-local ./dist --sarif results.sarif --fail-on high

# Baseline known findings once (reason + expiry are mandatory), then
# suppress them on later runs until the entries expire
python -m jshunter scan-local ./dist --write-baseline baseline.json \
    --baseline-reason "known test fixtures, ticket SEC-123" \
    --baseline-expires 2027-06-30
python -m jshunter scan-local ./dist --baseline baseline.json --fail-on high

# CI: fail only on findings that are new relative to the baseline
python -m jshunter scan-local ./dist --check-baseline baseline.json

# Scan a local repository's commit history for introduced secrets
python -m jshunter scan-git-history . --max-commits 200 --fail-on high

# Explicitly install a pre-commit hook that scans staged content
# (refuses to overwrite an existing hook without --force)
python -m jshunter install-hook .

# Tune the generic entropy detector (default 4.5 / 4.3 bits per char)
python -m jshunter scan-local ./dist --entropy-threshold 4.2

# Common options from a TOML config file (CLI flags still win)
python -m jshunter scan-local ./dist --config examples/jshunter.toml

# List the pattern library
python -m jshunter list
```

## Sample output (offline demo, fake secrets)

```text
Target demo (offline, fake secrets)  Files 1  Findings 14  Exposure score 0/100  Grade F
[CRITICAL] AWS Access Key ID - AKIAFA****(len=20) (demo-bundle.js:3, entropy 2.87, confidence high)
[CRITICAL] GitHub Personal Access Token - ghp_FA****(len=40) (demo-bundle.js:5, entropy 3.31, confidence high, checksum valid)
[CRITICAL] Google OAuth Client Secret - GOCSPX****(len=35) (demo-bundle.js:10, entropy 2.88, confidence high)
[CRITICAL] MongoDB Connection URI - mongod****(len=60) (demo-bundle.js:12, entropy 4.52, confidence high)
[CRITICAL] Stripe Live Secret Key - sk_liv****(len=28) (demo-bundle.js:4, entropy 3.59, confidence high)
[HIGH    ] Google API Key - AIzaFA****(len=39) (demo-bundle.js:6, entropy 2.71, confidence high)
[HIGH    ] Slack Webhook URL - https:****(len=77) (demo-bundle.js:8, entropy 4.18, confidence high)
[HIGH    ] Generic API Key Assignment - kX9$mQ****(len=19) (demo-bundle.js:9, entropy 4.25, confidence medium)
[HIGH    ] Generic High-Entropy String - xK9mQ2****(len=32) (demo-bundle.js:11, entropy 5.0, confidence medium)
[MEDIUM  ] Cloud Storage Bucket URL - https:****(len=53) (demo-bundle.js:15, entropy 4.05, confidence medium)
[MEDIUM  ] Generic Password Assignment - Tr0ub4****(len=16) (demo-bundle.js:9, entropy 3.88, confidence low)
[LOW     ] JSON Web Token - eyJhbG****(len=87) (demo-bundle.js:7, entropy 5.11, confidence high, JWT expired 2023-11-14T22:13:20Z)
[INFO    ] Internal API Endpoint - /api/v****(len=29) (demo-bundle.js:13, entropy 3.72, confidence medium)
[INFO    ] Internal API Endpoint - /admin****(len=19) (demo-bundle.js:14, entropy 3.58, confidence medium)
```

The demo GitHub token's payload is FAKE text with a locally computed
checksum suffix, purely so the demo shows a `checksum valid` verdict; it
is not a real credential.

## Pattern library

| Pattern | Severity | Why it matters |
|---|---|---|
| AWS Access Key ID | critical | AWS access key identifier embedded in client-side JS. |
| AWS Secret Access Key | critical | AWS secret access key assignment. |
| Google API Key | high | Google API key; check API restrictions and quota abuse. |
| Google OAuth Client Secret | critical | Google OAuth client secret; must stay server-side. |
| Firebase Database URL | medium | Firebase Realtime Database endpoint; verify security rules. |
| Stripe Live Secret Key | critical | Stripe live secret key must never ship to browsers. |
| Stripe Restricted Key | high | Stripe restricted live key exposed client-side. |
| Stripe Restricted Test Key | medium | Stripe restricted test key exposed client-side; lower impact than live, still should not ship. |
| GitHub Personal Access Token | critical | GitHub classic personal access token. |
| GitHub Fine-Grained Token | critical | GitHub fine-grained personal access token. |
| GitHub OAuth Token | critical | GitHub OAuth access token. |
| GitHub App Token | critical | GitHub App user-to-server (ghu_), server-to-server (ghs_) or refresh (ghr_) token. |
| JSON Web Token | high | Hard-coded JWT; may grant API access until expiry. |
| Private Key Block | critical | Private key material embedded in JavaScript. |
| Slack Webhook URL | high | Slack incoming webhook; allows posting to the workspace. |
| Slack Token | critical | Slack API token. |
| Discord Webhook URL | high | Discord webhook; allows posting to the channel. |
| SendGrid API Key | critical | SendGrid API key; enables mail sending as the owner. |
| Twilio API Key | high | Twilio API key SID pattern. |
| Mailgun API Key | high | Mailgun API key. |
| Square Access Token | critical | Square access token. |
| npm Access Token | critical | npm registry access token. |
| PyPI Upload Token | critical | PyPI upload token. |
| OpenAI API Key | critical | OpenAI-style API key. |
| Anthropic API Key | critical | Anthropic API key. |
| Telegram Bot Token | critical | Telegram bot token; full control of the bot. |
| Facebook Access Token | high | Facebook Graph API access token. |
| Basic Auth in URL | high | Credentials embedded directly in a URL. |
| MongoDB Connection URI | critical | MongoDB connection string, often with credentials. |
| SQL Database URI | critical | Database connection URI, often with credentials. |
| Redis URI With Password | high | Redis URI containing a password. |
| Cloud Storage Bucket URL | medium | Cloud storage bucket URL; verify public listing/write access. |
| Generic API Key Assignment | high | Hard-coded API key assignment. |
| Generic Secret Assignment | high | Hard-coded secret assignment. |
| Generic Password Assignment | medium | Hard-coded password assignment. |
| Bearer Token Assignment | high | Hard-coded bearer token. |
| Internal API Endpoint | info | Internal/API endpoint path worth mapping for authorization tests. |
| Generic High-Entropy String | low/medium/high | Heuristic entropy detector (not a regex pattern) with contextual scoring by assigned name; low/medium confidence (never high), verify manually. |

## Ethics and authorized use

Only scan systems you own or have explicit permission to test, such as an
in-scope bug bounty program. `scan` refuses to run without
`--i-am-authorized`; `scan-local`, `scan-git-history` and `scan-staged`
only read local paths/repositories you point them at, and the
pre-commit hook is written only when you explicitly run `install-hook`.
If you find a real secret, rotate it and move it server-side; never use it beyond confirming exposure inside your
authorization. All demo values are obviously fake.

## Roadmap

- [x] Source-map unpacking to scan original sources (v1.2.0)
- [x] Local file/directory scan, GitHub checksum verification, baseline
  suppression, `--fail-on` CI gate, SARIF output (v1.3.0)
- [x] Local git history scan, explicit pre-commit hook install,
  `--entropy-threshold`, `--check-baseline` CI mode (v1.4.0)
- [x] Contextual entropy scoring, baseline expiry + mandatory reason
  (v2 format, v1 still readable), TOML config file, JSON
  `schema_version`, interactive standalone HTML report (v1.5.0)
- [ ] Webpack chunk discovery beyond the landing page
- [ ] Verified-live checks for selected key types (opt-in)
- [ ] Arabic report template

## Tests

```bash
python -m pytest tests -q
```

## Author

**Musab (Erdem Seven X Hex)** — independent security researcher working on
Android security, CSRF and prompt injection; active on HackerOne,
Gray Swan and Genbounty.

## License

MIT
