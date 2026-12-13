"""Synthetic benchmark cases with known ground truth (v1.6.0).

Every value here is invented for measurement: payloads are generated
deterministically from fixed seeds or assembled from obvious fragments
(``FAKE``, ``EXAMPLE``, ``SYNTHETIC``), so this file contains no real
credential and no credential-shaped literal worth stealing. A
checksum-valid GitHub-shaped value is minted locally with the same
CRC32 helper the demo uses; GitHub only honours tokens it issued.

Ground truth means "a real secret / exposure a human should act on",
*not* "whatever the tool currently reports". Deliberate design choices
therefore show up as measured errors instead of being defined away:

* a checksum-invalid GitHub-shaped fixture is a negative case, even
  though the tool reports it downgraded (``needs-review``) by design;
* a high-entropy value under an innocent name (``contentHash``) is a
  negative case, even though the tool reports it downgraded;
* an expired JWT and a public API path are negative cases;
* split/concatenated and unquoted secrets are positive cases the tool
  is expected to miss.

That is the point of the benchmark: precision/recall plus the
confidence-tier breakdown of the errors, measured honestly. See
BENCHMARKS.md for the numbers and the limits of this measurement.
"""
from __future__ import annotations

import base64
import hashlib
import json
import random
import string
import sys
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from jshunter.checksums import github_checksum_suffix  # noqa: E402

_ALNUM = string.ascii_letters + string.digits


def _payload(seed: int, length: int, alphabet: str = _ALNUM) -> str:
    """Deterministic synthetic payload (seeded, not a real secret)."""
    rng = random.Random(seed)
    return "".join(rng.choice(alphabet) for _ in range(length))


def _entropy(value: str) -> float:
    import math
    from collections import Counter
    counts = Counter(value)
    return -sum((c / len(value)) * math.log2(c / len(value))
                for c in counts.values())


def _strong(seed: int, length: int = 32) -> str:
    """High-entropy synthetic string with mixed character classes.

    The seed is advanced until the value clears 4.8 bits/char, so a
    case tests entropy/context handling, not an accident of one seed
    landing below the detector threshold.
    """
    while True:
        value = "K9" + _payload(seed, length)[2:]
        if _entropy(value) >= 4.8:
            return value
        seed += 1000


def _gh_token(prefix: str, seed: int, valid_checksum: bool) -> str:
    body = _payload(seed, 30)
    suffix = github_checksum_suffix(body)
    if not valid_checksum:
        # Flip the last checksum character to a different base62 char.
        suffix = suffix[:-1] + ("0" if suffix[-1] != "0" else "1")
    return prefix + body + suffix


def _jwt(exp: int | None, seed: int) -> str:
    def part(obj: dict) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    claims: dict = {"sub": "synthetic-benchmark"}
    if exp is not None:
        claims["exp"] = exp
    signature = _payload(seed, 24, string.ascii_letters + string.digits
                         + "-_")
    return f"{part({'alg': 'HS256', 'typ': 'JWT'})}.{part(claims)}." \
           f"{signature}"


@dataclass(frozen=True)
class Case:
    id: str
    category: str
    text: str
    expect_finding: bool
    expect_type: str | None = None
    note: str = ""


def _case(id_: str, category: str, text: str, expect: bool,
          expect_type: str | None = None, note: str = "") -> Case:
    return Case(id_, category, text, expect, expect_type, note)


_F = "FAKE"
CASES: list[Case] = [
    # --- vendor formats: real-shaped synthetic secrets ----------------
    _case("aws-access-key", "vendor-format",
          f'const k = "AKIA{_payload(1, 16, string.ascii_uppercase + string.digits)}";',
          True, "AWS Access Key ID"),
    _case("aws-secret-assignment", "vendor-format",
          f'const c = {{aws_secret: "{_payload(2, 40, _ALNUM + "/+")}="}};',
          True, "AWS Secret Access Key"),
    _case("stripe-live", "vendor-format",
          f'const k = "sk_live_{_payload(3, 24)}";',
          True, "Stripe Live Secret Key"),
    _case("stripe-restricted-live", "vendor-format",
          f'const k = "rk_live_{_payload(4, 24)}";',
          True, "Stripe Restricted Key"),
    _case("github-fine-grained", "vendor-format",
          f'const k = "github_pat_{_payload(5, 30)}";',
          True, "GitHub Fine-Grained Token"),
    _case("google-api-key", "vendor-format",
          f'const k = "AIza{_payload(6, 35, _ALNUM + "-_")}";',
          True, "Google API Key"),
    _case("google-oauth-secret", "vendor-format",
          f'const k = "GOCSPX-{_payload(7, 28, _ALNUM + "-_")}";',
          True, "Google OAuth Client Secret"),
    _case("slack-token", "vendor-format",
          f'const k = "xoxb-{_payload(8, 10, string.digits)}-'
          f'{_payload(9, 12)}";', True, "Slack Token"),
    _case("slack-webhook", "vendor-format",
          f'const u = "https://hooks.slack.com/services/T{_payload(10, 8, string.ascii_uppercase + string.digits)}'
          f'/B{_payload(11, 8, string.ascii_uppercase + string.digits)}'
          f'/{_payload(12, 24)}";', True, "Slack Webhook URL"),
    _case("discord-webhook", "vendor-format",
          f'const u = "https://discord.com/api/webhooks/'
          f'{_payload(13, 18, string.digits)}/{_payload(14, 30, _ALNUM + "-_")}";',
          True, "Discord Webhook URL"),
    _case("sendgrid", "vendor-format",
          f'const k = "SG.{_payload(15, 22, _ALNUM + "-_")}.'
          f'{_payload(16, 43, _ALNUM + "-_")}";',
          True, "SendGrid API Key"),
    _case("npm-token", "vendor-format",
          f'const k = "npm_{_payload(17, 36)}";',
          True, "npm Access Token"),
    _case("openai-key", "vendor-format",
          f'const k = "sk-proj-{_payload(18, 30, _ALNUM + "-_")}";',
          True, "OpenAI API Key"),
    _case("anthropic-key", "vendor-format",
          f'const k = "sk-ant-{_payload(19, 30, _ALNUM + "-_")}";',
          True, "Anthropic API Key"),
    _case("private-key-header", "vendor-format",
          'const k = "-----BEGIN RSA PRIVATE KEY-----";',
          True, "Private Key Block"),
    _case("mongodb-uri", "vendor-format",
          'const u = "mongodb+srv://svc:SYNTHETICpass9@'
          'cluster0.example.net/app";', True, "MongoDB Connection URI"),
    _case("telegram-bot", "vendor-format",
          f'const k = "{_payload(20, 9, string.digits)}:AA'
          f'{_payload(21, 32, _ALNUM + "-_")}";',
          True, "Telegram Bot Token"),
    _case("twilio-key", "vendor-format",
          f'const k = "SK{_payload(22, 32, "0123456789abcdef")}";',
          True, "Twilio API Key"),
    _case("mailgun-key", "vendor-format",
          f'const k = "key-{_payload(23, 32)}";',
          True, "Mailgun API Key"),
    _case("basic-auth-url", "vendor-format",
          'const u = "https://svc:SYNTHETICpass9@internal.example.net/x";',
          True, "Basic Auth in URL"),
    # --- vendor formats: malformed / public counterparts --------------
    _case("aws-key-truncated", "vendor-format",
          'const k = "AKIA1234567890";', False,
          note="too short for the AWS shape"),
    _case("stripe-live-short", "vendor-format",
          'const k = "sk_live_12345678";', False,
          note="below the pattern length floor"),
    _case("stripe-publishable", "vendor-format",
          f'const k = "pk_live_{_payload(24, 24)}";', False,
          note="publishable keys are public by design"),
    _case("github-token-short-fake", "vendor-format",
          f'const k = "ghp_{_F * 5}";', False,
          note="short and obviously fake"),
    _case("google-key-short", "vendor-format",
          'const k = "AIza1234567890";', False),
    # --- checksum ------------------------------------------------------
    _case("github-checksum-valid", "checksum",
          f'const k = "{_gh_token("ghp_", 30, True)}";', True,
          "GitHub Personal Access Token",
          "locally minted checksum; format confirmed, not issued"),
    _case("github-oauth-checksum-valid", "checksum",
          f'const k = "{_gh_token("gho_", 31, True)}";', True,
          "GitHub OAuth Token"),
    _case("github-checksum-invalid", "checksum",
          f'const k = "{_gh_token("ghp_", 32, False)}";', False,
          note="fixture-shaped: reported downgraded by design"),
    _case("github-app-checksum-invalid", "checksum",
          f'const k = "{_gh_token("ghs_", 33, False)}";', False,
          note="fixture-shaped: reported downgraded by design"),
    # --- generic assignments -------------------------------------------
    _case("generic-api-key", "generic-assignment",
          'const c = {api_key: "kX9$mQ2!vR7#zL4&pW8"};', True,
          "Generic API Key Assignment"),
    _case("generic-client-secret", "generic-assignment",
          f'const c = {{client_secret: "{_strong(40, 28)}"}};', True,
          "Generic Secret Assignment"),
    _case("generic-password", "generic-assignment",
          'const c = {password: "Tr0ub4dor&3-synth"};', True,
          "Generic Password Assignment"),
    _case("bearer-token", "generic-assignment",
          f'const h = {{authorization: "Bearer {_strong(41, 28)}"}};',
          True, "Bearer Token Assignment"),
    _case("generic-api-key-placeholder", "generic-assignment",
          'const c = {api_key: "your-api-key-here-please"};', False),
    _case("generic-secret-changeme", "generic-assignment",
          'const c = {secret_key: "changeme-changeme-1234"};', False),
    _case("generic-password-weak-placeholder", "generic-assignment",
          'const c = {password: "password123"};', False,
          note="placeholder denylist; also a weak real password shape"),
    _case("generic-api-key-low-entropy", "generic-assignment",
          'const c = {api_key: "aaaaaaaaaaaaaaaaaaaa"};', False),
    _case("generic-api-key-empty", "generic-assignment",
          'const c = {api_key: ""};', False),
    # --- entropy + context ---------------------------------------------
    _case("entropy-session-token", "entropy-context",
          f'const sessionToken = "{_strong(50)}";', True,
          "Generic High-Entropy String"),
    _case("entropy-signing-key", "entropy-context",
          f'const signingKey = "{_strong(51)}";', True,
          "Generic High-Entropy String"),
    _case("entropy-header-label", "entropy-context",
          f'setHeader("x-api-key", "{_strong(52)}");', True,
          "Generic High-Entropy String"),
    _case("entropy-neutral-name", "entropy-context",
          f'const v = "{_strong(53, 40)}";', True,
          "Generic High-Entropy String",
          "unlabeled secret; heuristic only"),
    _case("entropy-password-hash", "entropy-context",
          f'const passwordHash = "{_strong(54)}";', True,
          "Generic High-Entropy String",
          "leaked hash is sensitive; innocent signal downgrades it"),
    _case("entropy-content-hash", "entropy-context",
          f'const contentHash = "{_strong(55)}";', False,
          note="innocent name: reported downgraded by design"),
    _case("entropy-public-key", "entropy-context",
          f'const publicKey = "{_strong(56)}";', False,
          note="public by name: reported downgraded by design"),
    _case("entropy-example-token", "entropy-context",
          f'const exampleToken = "{_strong(57)}";', False,
          note="example by name: reported downgraded by design"),
    _case("entropy-test-fixture", "entropy-context",
          f'const testFixture = "{_strong(58)}";', False,
          note="fixture by name: reported downgraded by design"),
    _case("entropy-build-id", "entropy-context",
          f'const buildId = "{_strong(59)}";', False,
          note="build identifier: reported downgraded by design"),
    _case("entropy-monkey-id", "entropy-context",
          f'const monkey = "{_strong(60, 40)}";', False,
          note="neutral name, innocent random ID; word-split guard "
               "means 'key' inside 'monkey' must not raise it"),
    # --- innocent high-entropy formats ---------------------------------
    _case("uuid", "innocent-formats",
          'const id = "123e4567-e89b-12d3-a456-426614174000";', False),
    _case("sha256-hex", "innocent-formats",
          f'const h = "{hashlib.sha256(b"synthetic benchmark").hexdigest()}";',
          False),
    _case("sha1-hex", "innocent-formats",
          f'const h = "{hashlib.sha1(b"synthetic benchmark").hexdigest()}";',
          False),
    _case("git-sha", "innocent-formats",
          f'const rev = "{hashlib.sha1(b"synthetic commit").hexdigest()}";',
          False),
    _case("sri-hash", "innocent-formats",
          'const s = "sha384-' + base64.b64encode(
              hashlib.sha384(b"synthetic benchmark").digest()
          ).decode() + '";', False),
    _case("integrity-attribute", "innocent-formats",
          'const el = {integrity: "sha384-' + base64.b64encode(
              hashlib.sha384(b"synthetic asset").digest()
          ).decode() + '"};', False),
    _case("etag-value", "innocent-formats",
          f'const etag = "{_strong(70, 36)}";', False,
          note="integrity context: excluded outright"),
    _case("domain-url", "innocent-formats",
          'const u = "https://assets.example-cdn.com/app/main.js";',
          False),
    _case("hashed-filename", "innocent-formats",
          f'const f = "main.{_payload(71, 20).lower()}.js";', False),
    _case("data-uri-image", "innocent-formats",
          'const img = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUg'
          'AAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQ'
          'AAAABJRU5ErkJggg==";', False),
    _case("base64-image-chunk", "innocent-formats",
          f'const imgChunk = "{_payload(72, 44, _ALNUM + "+/")}=";',
          False, note="unlabeled base64 asset data"),
    # --- placeholders that still match vendor shapes -------------------
    _case("placeholder-stripe-fake", "placeholders",
          f'const k = "sk_live_{_F * 4}1234";', False,
          note="docs placeholder; vendor shape still matches"),
    _case("placeholder-slack-example", "placeholders",
          'const u = "https://hooks.slack.com/services/TEXAMPLE00/'
          'BEXAMPLE00/EXAMPLEEXAMPLEEXAMPLE00";', False,
          note="docs placeholder; vendor shape still matches"),
    _case("placeholder-aws-example", "placeholders",
          f'const k = "AKIA{_F * 3}1234";', False,
          note="docs placeholder; vendor shape still matches"),
    _case("placeholder-generic-example", "placeholders",
          'const c = {api_key: "example-api-key-000000"};', False),
    # --- exposure indicators -------------------------------------------
    _case("internal-endpoint", "exposure",
          'fetch("/api/v1/internal/users/export");', True,
          "Internal API Endpoint"),
    _case("admin-endpoint", "exposure",
          'fetch("/admin/debug/config");', True,
          "Internal API Endpoint"),
    _case("bucket-url", "exposure",
          'const b = "https://demo-assets.s3.eu-west-1.amazonaws.com'
          '/app.js";', True, "Cloud Storage Bucket URL"),
    _case("firebase-url", "exposure",
          'const b = "https://synthetic-demo.firebaseio.com";', True,
          "Firebase Database URL"),
    _case("public-api-endpoint", "exposure",
          'fetch("/api/v1/products/list");', False,
          note="public endpoint; endpoint mapping still reports it"),
    _case("public-version-endpoint", "exposure",
          'fetch("/v1/status/health");', False,
          note="public endpoint; endpoint mapping still reports it"),
    # --- JWT ------------------------------------------------------------
    _case("jwt-unexpired", "jwt",
          f'const j = "{_jwt(4102444800 - 86400, 80)}";', True,
          "JSON Web Token"),
    _case("jwt-no-exp", "jwt",
          f'const j = "{_jwt(None, 81)}";', True, "JSON Web Token"),
    _case("jwt-expired", "jwt",
          f'const j = "{_jwt(1700000000, 82)}";', False,
          note="expired: reported at low severity by design"),
    _case("jwt-malformed-short", "jwt",
          'const j = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0";', False,
          note="two segments only, no signature"),
    # --- known-miss shapes (positive ground truth) ----------------------
    _case("split-concatenated-secret", "known-miss",
          'const k = "sk_" + "live_" + "' + _payload(90, 24) + '";',
          True, note="string concatenation defeats pattern matching"),
    _case("array-joined-secret", "known-miss",
          'const k = ["ghp", "_", "' + _payload(91, 36) + '"].join("");',
          True, note="array join defeats the vendor pattern; the bare fragment may still trip the entropy detector"),
    _case("unquoted-generic-secret", "known-miss",
          f'API_KEY={_strong(92, 36)}', True,
          note="unquoted .env-style assignment; quoted strings only"),
    _case("stripe-test-secret", "known-miss",
          f'const k = "sk_test_{_payload(93, 24)}";', True,
          note="no sk_test pattern; entropy detector may still catch it"),
    _case("short-password", "known-miss",
          'const c = {password: "Xk9!mQ2"};', True,
          note="short password below the generic entropy floor"),
    _case("spaced-secret-comment", "known-miss",
          '// key: s k _ l i v e _ ' + " ".join(_payload(94, 16)),
          True, note="character-spaced secret in a comment"),
]
