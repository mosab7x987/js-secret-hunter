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
- **Baseline / allowlist**: `--write-baseline FILE` records current
  findings (truncated SHA-256 fingerprint + type/source/line/severity,
  never the secret, not even redacted); later runs with `--baseline FILE`
  suppress matches and report a suppressed count. Matching is on
  fingerprint+type+source, so the same value in another file still
  surfaces and renaming a file resurfaces its findings, while line shifts
  do not. Caveat: a hash of a low-entropy password can be brute-forced by
  anyone who can read the baseline - treat it as sensitive, keep it
  outside the scanned tree (or it gets scanned as JSON), and rotate real
  secrets instead of baselining them where possible.
- **CI gate**: `--fail-on <severity>` exits 1 when any kept finding (after
  baseline suppression) is at that severity or higher. Exit codes: 0 =
  clean/pass, 1 = `--fail-on` tripped or fetch/report-write failure,
  2 = usage/authorization/baseline error.
- **SARIF 2.1.0 export** (`--sarif FILE`): rules for every pattern plus the
  entropy detector, level mapped from severity (critical/high = error,
  medium = warning, low/info = note), line locations with **no source
  snippet**, redacted messages only, and the finding fingerprint as a
  `partialFingerprints` value for tracking across runs.
- **Generic high-entropy detection**: quoted, token-shaped strings with
  high Shannon entropy are flagged even without a vendor format or an
  obvious variable name, with exclusions for hex hashes, UUIDs, URLs,
  domains, data URIs, SRI/integrity hashes, file names and placeholders.
  It is a heuristic - reported at low/medium confidence, never high - and
  only sees quoted strings, so unquoted or split/concatenated secrets are
  missed. Generic `api_key`/`secret`/`password` assignments must also pass
  an entropy check and a placeholder denylist.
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
- **Exposure score 0-100 with grade A-F**, terminal summary, JSON, SARIF
  and a dark HTML report.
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

# Baseline known findings once, then suppress them on later runs
python -m jshunter scan-local ./dist --write-baseline baseline.json
python -m jshunter scan-local ./dist --baseline baseline.json --fail-on high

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
| Generic High-Entropy String | medium/high | Heuristic entropy detector (not a regex pattern); low/medium confidence, verify manually. |

## Ethics and authorized use

Only scan systems you own or have explicit permission to test, such as an
in-scope bug bounty program. `scan` refuses to run without
`--i-am-authorized`; `scan-local` only reads paths you point it at.
If you find a real secret, rotate it and move it server-side; never use it beyond confirming exposure inside your
authorization. All demo values are obviously fake.

## Roadmap

- [x] Source-map unpacking to scan original sources (v1.2.0)
- [x] Local file/directory scan, GitHub checksum verification, baseline
  suppression, `--fail-on` CI gate, SARIF output (v1.3.0)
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
