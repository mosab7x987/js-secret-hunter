![cover](assets/cover.webp)

![JS Secret Hunter](assets/banner.svg)

# 🕵️ JS Secret Hunter

![tests](https://github.com/mosab7x987/js-secret-hunter/actions/workflows/tests.yml/badge.svg) ![license](https://img.shields.io/badge/license-MIT-green) ![python](https://img.shields.io/badge/python-3.10%2B-blue) ![deps](https://img.shields.io/badge/dependencies-zero-brightgreen)

Authorized scanner that downloads a site's JavaScript and hunts exposed
secrets, tokens and internal API endpoints — then reports them **redacted**,
severity-ranked and scored. Built for bug bounty hunters and defenders who
want to know what their front end is leaking before someone else does.

## Features

- **34 patterns**: cloud keys, payment keys, GitHub/Slack/Discord
  tokens and webhooks, JWTs, private keys, database URIs, AI provider keys,
  cloud bucket URLs and internal API endpoints.
- **Same-origin crawler**: fetches the page, inline scripts and same-origin
  JS assets with hard bounds on file count and size. Redirects that leave the target origin are not followed into the scan.
- **Entropy filtering**: generic `api_key`/`secret`/`password` heuristics
  must pass a Shannon-entropy check and a placeholder denylist, cutting the
  false positives that make naive grep unusable.
- **Redacted by design**: reports show only a short prefix and length, never
  the full secret.
- **Exposure score 0-100 with grade A-F**, terminal summary, JSON and a
  dark HTML report.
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

# List the pattern library
python -m jshunter list
```

## Sample output (offline demo, fake secrets)

```text
Target demo (offline, fake secrets)  Files 1  Findings 12  Exposure score 0/100  Grade F
[CRITICAL] AWS Access Key ID - AKIAFA****(len=20) (demo-bundle.js:3, entropy 2.87)
[CRITICAL] GitHub Personal Access Token - ghp_FA****(len=40) (demo-bundle.js:5, entropy 2.92)
[CRITICAL] MongoDB Connection URI - mongod****(len=60) (demo-bundle.js:10, entropy 4.52)
[CRITICAL] Stripe Live Secret Key - sk_liv****(len=28) (demo-bundle.js:4, entropy 3.59)
[HIGH    ] Generic API Key Assignment - kX9$mQ****(len=19) (demo-bundle.js:9, entropy 4.25)
[HIGH    ] Google API Key - AIzaFA****(len=39) (demo-bundle.js:6, entropy 2.71)
[HIGH    ] JSON Web Token - eyJhbG****(len=65) (demo-bundle.js:7, entropy 4.93)
[HIGH    ] Slack Webhook URL - https:****(len=77) (demo-bundle.js:8, entropy 4.18)
[MEDIUM  ] Cloud Storage Bucket URL - https:****(len=53) (demo-bundle.js:13, entropy 4.05)
[MEDIUM  ] Generic Password Assignment - Tr0ub4****(len=16) (demo-bundle.js:9, entropy 3.88)
[INFO    ] Internal API Endpoint - /api/v****(len=29) (demo-bundle.js:11, entropy 3.72)
[INFO    ] Internal API Endpoint - /admin****(len=19) (demo-bundle.js:12, entropy 3.58)
```

## Pattern library

| Pattern | Severity | Why it matters |
|---|---|---|
| AWS Access Key ID | critical | AWS access key identifier embedded in client-side JS. |
| AWS Secret Access Key | critical | AWS secret access key assignment. |
| Google API Key | high | Google API key; check API restrictions and quota abuse. |
| Firebase Database URL | medium | Firebase Realtime Database endpoint; verify security rules. |
| Stripe Live Secret Key | critical | Stripe live secret key must never ship to browsers. |
| Stripe Restricted Key | high | Stripe restricted key exposed client-side. |
| GitHub Personal Access Token | critical | GitHub classic personal access token. |
| GitHub Fine-Grained Token | critical | GitHub fine-grained personal access token. |
| GitHub OAuth Token | critical | GitHub OAuth access token. |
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

## Ethics and authorized use

Only scan systems you own or have explicit permission to test, such as an
in-scope bug bounty program. `scan` refuses to run without
`--i-am-authorized`. If you find a real secret, rotate it and move it
server-side; never use it beyond confirming exposure inside your
authorization. All demo values are obviously fake.

## Roadmap

- [ ] Source-map unpacking to scan original sources
- [ ] Webpack chunk discovery beyond the landing page
- [ ] SARIF output for CI pipelines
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
