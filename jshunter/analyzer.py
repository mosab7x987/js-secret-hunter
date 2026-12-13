"""Analyze JavaScript text for exposed secrets and endpoints."""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import re
import time
from collections import Counter
from datetime import datetime, timezone

from .checksums import verify_github_token
from .patterns import PATTERNS

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_PENALTY = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 1}
CONFIDENCE_ORDER = {"high": 0, "medium": 1, "low": 2}
# Low-confidence heuristic hits should not tank the exposure score as hard
# as a distinctive vendor-format key.
_CONFIDENCE_FACTOR = {"high": 1.0, "medium": 0.7, "low": 0.4}

_PLACEHOLDERS = (
    "example", "placeholder", "your-", "your_", "changeme", "change-me",
    "xxxx", "000000", "123456", "password123", "insert", "todo", "dummy",
    "sample", "test-test", "lorem",
)

# --- Generic high-entropy string detection -------------------------------
# Quoted, token-shaped strings only. This is a heuristic: it is reported at
# medium/low confidence and never outranks a vendor-format pattern match on
# the same value (overlap resolution below drops it in that case).
_QUOTED = re.compile(r"""(["'`])([^"'`\n]{20,256})\1""")
_TOKEN_SHAPE = re.compile(r"^[A-Za-z0-9+/=_\-.~!$#%^*]+$")
_UUID = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_SRI = re.compile(r"^sha(?:1|224|256|384|512)-", re.I)
_DOMAIN_LIKE = re.compile(
    r"^(?:www\.)?[a-z0-9\-]+(?:\.[a-z0-9\-]+)+"
    r"(?:\.(?:com|net|org|io|dev|app|co|gov|edu|info|xyz|cloud|site|online))"
    r"(?:[/:?#].*)?$", re.I)
_FILE_LIKE = re.compile(
    r"\.(?:js|mjs|css|map|json|html?|png|jpe?g|gif|svg|webp|woff2?|ttf|"
    r"ico|txt|xml|wasm)(?:[?#].*)?$", re.I)
# Context words that make a high-entropy string look like a checksum/hash
# rather than a credential.
_HASH_CONTEXT = re.compile(
    r"integrity|checksum|etag|digest|fingerprint|content[_-]?hash|"
    r"chunk[_-]?hash|sha(?:1|224|256|384|512)\b|md5\b", re.I)
_SECRET_CONTEXT = re.compile(
    r"secret|token|api[_-]?key|auth|password|passwd|credential|private[_-]?key",
    re.I)


def shannon_entropy(value: str) -> float:
    """Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def redact(secret: str) -> str:
    """Show only a short prefix; never leak the full value in reports."""
    if len(secret) <= 8:
        return secret[:2] + "****"
    return f"{secret[:6]}****(len={len(secret)})"


def fingerprint(type_: str, source: str, secret: str) -> str:
    """Stable truncated SHA-256 identifying one finding without the secret.

    Used by baseline files and SARIF partialFingerprints. Type and
    source are mixed in, so the same value elsewhere fingerprints
    differently. See baseline.py for the low-entropy caveat.
    """
    material = f"{type_}\x00{source}\x00{secret}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()[:16]


def _is_placeholder(value: str) -> bool:
    lowered = value.lower()
    return any(marker in lowered for marker in _PLACEHOLDERS)


def decode_jwt_expiry(secret: str, now: float | None = None) -> dict | None:
    """Decode a JWT payload's ``exp`` claim without exposing other claims.

    Returns {"expires_at": ISO-8601 UTC or None, "expired": bool or None},
    or None if the payload is not decodable JSON. Only ``exp`` is read;
    subject/issuer/custom claims are deliberately not reported.
    """
    parts = secret.split(".")
    if len(parts) != 3:
        return None
    payload = parts[1]
    try:
        raw = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
        claims = json.loads(raw.decode("utf-8"))
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    if not isinstance(claims, dict):
        return None
    exp = claims.get("exp")
    if not isinstance(exp, (int, float)) or isinstance(exp, bool):
        return {"expires_at": None, "expired": None}
    if not 0 < exp < 4102444800:  # sanity: before 2100-01-01
        return {"expires_at": None, "expired": None}
    expires_at = datetime.fromtimestamp(exp, tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")
    current = time.time() if now is None else now
    return {"expires_at": expires_at, "expired": exp <= current}


ENTROPY_THRESHOLD_MIN = 3.0
ENTROPY_THRESHOLD_MAX = 6.0


def validate_entropy_threshold(value: float | None) -> float | None:
    """Check a user-supplied entropy threshold is in a sane range.

    The default (None) is length-dependent: 4.5 bits/char below 40
    chars, 4.3 at 40+. A supplied value replaces both. Lower values
    catch more (and more false positives - IDs, hashes that slip the
    exclusions); higher values miss shorter/weaker-looking secrets.
    Below 3.0 almost any mixed string qualifies; above 6.0 almost no
    quoted string of realistic length can qualify, so both are
    rejected instead of silently scanning with a useless setting.
    """
    if value is None:
        return None
    if not ENTROPY_THRESHOLD_MIN <= value <= ENTROPY_THRESHOLD_MAX:
        raise ValueError(
            f"--entropy-threshold must be between "
            f"{ENTROPY_THRESHOLD_MIN} and {ENTROPY_THRESHOLD_MAX} "
            "bits per character")
    return value


def _entropy_candidate(value: str, context: str,
                       entropy_threshold: float | None = None
                       ) -> tuple[str, str] | None:
    """Classify a quoted string as a generic high-entropy secret, or None.

    Returns (severity, confidence). Exclusions target the usual false
    positives: hex hashes, UUIDs, URLs/domains, data URIs, SRI hashes,
    file names and placeholders.
    """
    if not _TOKEN_SHAPE.match(value):
        return None
    lowered = value.lower()
    if _is_placeholder(value) or "fake" in lowered:
        return None
    if "://" in value or lowered.startswith(("data:", "www.", "/")):
        return None
    if _UUID.match(value) or _SRI.match(value):
        return None
    if _HEX.match(value) and len(value) >= 32:
        return None  # MD5/SHA-*/git-style hex digest, not a credential shape
    if _DOMAIN_LIKE.match(value) or _FILE_LIKE.search(value):
        return None
    if _HASH_CONTEXT.search(context):
        return None
    # Repetition of a short unit ("abcabcabc...") is not a secret.
    for unit in range(1, 9):
        if len(value) % unit == 0 and value == value[:unit] * (len(value) // unit):
            return None
    classes = sum(bool(re.search(cls, value)) for cls in
                  (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))
    if classes < 3 or not re.search(r"[A-Za-z]", value) \
            or not re.search(r"[0-9]", value):
        return None
    entropy = shannon_entropy(value)
    threshold = entropy_threshold if entropy_threshold is not None else \
        (4.3 if len(value) >= 40 else 4.5)
    if entropy < threshold:
        return None
    if _SECRET_CONTEXT.search(context):
        return "high", "medium"
    if entropy >= 5.0 and len(value) >= 32:
        return "medium", "medium"
    return "medium", "low"


def _candidate_rank(c: dict) -> tuple:
    """Best-first ordering for overlap resolution."""
    return (1 if c["_generic"] else 0,
            SEVERITY_ORDER.get(c["severity"], 99),
            CONFIDENCE_ORDER.get(c["confidence"], 99),
            -len(c["_secret"]))


def _overlaps(a: dict, b: dict) -> bool:
    start = max(a["_start"], b["_start"])
    end = min(a["_end"], b["_end"])
    if end <= start:
        return False
    if a["_secret"] == b["_secret"]:
        return True
    shorter = min(a["_end"] - a["_start"], b["_end"] - b["_start"])
    return (end - start) >= shorter * 0.5


def analyze_text(text: str, source: str = "<inline>",
                 now: float | None = None,
                 entropy_threshold: float | None = None) -> list[dict]:
    """Return deduplicated, redacted findings for one JS source.

    The same value matched by several patterns (e.g. an Anthropic key also
    matching the OpenAI shape, or a vendor key also matching a generic
    assignment) is reported once, under the most specific pattern, with an
    ``occurrences`` count for repeats within this source.

    ``entropy_threshold`` (bits/char, 3.0-6.0) overrides the generic
    high-entropy detector's default length-dependent threshold only;
    vendor patterns and the generic-assignment entropy filter are
    unaffected. Raises ValueError for an out-of-range threshold.
    """
    validate_entropy_threshold(entropy_threshold)
    lines = text.splitlines()
    offsets: list[int] = []
    pos = 0
    for line in lines:
        offsets.append(pos)
        pos += len(line) + 1

    def line_number(index: int) -> int:
        lo, hi = 0, len(offsets) - 1
        result = 1
        while lo <= hi:
            mid = (lo + hi) // 2
            if offsets[mid] <= index:
                result = mid + 1
                lo = mid + 1
            else:
                hi = mid - 1
        return result

    candidates: list[dict] = []
    by_key: dict[tuple[str, str], dict] = {}

    def add(type_: str, severity: str, confidence: str, description: str,
            secret: str, start: int, end: int, generic: bool,
            extra: dict | None = None) -> None:
        key = (type_, secret)
        existing = by_key.get(key)
        if existing is not None:
            existing["occurrences"] += 1
            return
        finding = {
            "type": type_,
            "severity": severity,
            "confidence": confidence,
            "description": description,
            "source": source,
            "line": line_number(start),
            "redacted": redact(secret),
            "fingerprint": fingerprint(type_, source, secret),
            "entropy": round(shannon_entropy(secret), 2),
            "occurrences": 1,
            "_secret": secret, "_start": start, "_end": end,
            "_generic": generic,
        }
        if extra:
            finding.update(extra)
        by_key[key] = finding
        candidates.append(finding)

    for pattern in PATTERNS:
        for match in pattern.regex.finditer(text):
            secret = match.group("secret")
            entropy = shannon_entropy(secret)
            if pattern.generic:
                # Heuristic patterns need entropy + placeholder filtering.
                if entropy < 3.0 or _is_placeholder(secret):
                    continue
                confidence = "medium" if entropy >= 4.2 else "low"
            else:
                confidence = pattern.confidence
            severity, description, extra = pattern.severity, pattern.description, None
            if pattern.name == "JSON Web Token":
                jwt = decode_jwt_expiry(secret, now=now)
                if jwt is not None:
                    extra = {"jwt_expires_at": jwt["expires_at"],
                             "jwt_expired": jwt["expired"]}
                    if jwt["expired"] is True:
                        severity = "low"
                        description = (f"Hard-coded JWT, expired at "
                                       f"{jwt['expires_at']}; rotate/remove it, "
                                       f"but it should no longer grant access.")
                    elif jwt["expired"] is False:
                        description = (f"Hard-coded JWT expiring at "
                                       f"{jwt['expires_at']}; may grant API "
                                       f"access until then.")
                    else:
                        description = ("Hard-coded JWT with no readable exp "
                                       "claim; treat as live until proven "
                                       "otherwise.")
            checksum = verify_github_token(secret)
            if checksum is not None:
                extra = {**(extra or {}),
                         "checksum": "valid" if checksum else "invalid"}
                if checksum:
                    confidence = "high"
                    description += (" Checksum verifies against GitHub's "
                                    "documented token format.")
                else:
                    # A gh*_ value with a bad CRC32 suffix is almost
                    # certainly an example/fixture, not an issued token.
                    # Keep the finding, drop confidence to low.
                    confidence = "low"
                    description += (" Checksum does NOT verify against "
                                    "GitHub's documented token format; "
                                    "likely an example or fixture, not an "
                                    "issued token - verify manually.")
            add(pattern.name, severity, confidence, description, secret,
                match.start("secret"), match.end("secret"), pattern.generic,
                extra)

    for match in _QUOTED.finditer(text):
        value = match.group(2)
        context = text[max(0, match.start() - 60):match.start()]
        classified = _entropy_candidate(value, context, entropy_threshold)
        if classified is None:
            continue
        severity, confidence = classified
        add("Generic High-Entropy String", severity, confidence,
            "Quoted high-entropy string with no vendor format; heuristic "
            "only - verify manually, it may be a hash, ID or public token.",
            value, match.start(2), match.end(2), generic=True)

    kept: list[dict] = []
    for candidate in sorted(candidates, key=_candidate_rank):
        winner = next((k for k in kept if _overlaps(candidate, k)), None)
        if winner is None:
            kept.append(candidate)
        elif candidate["_secret"] == winner["_secret"]:
            winner["occurrences"] = max(winner["occurrences"],
                                        candidate["occurrences"])
    findings = [{k: v for k, v in f.items() if not k.startswith("_")}
                for f in kept]
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]],
                                 CONFIDENCE_ORDER.get(f["confidence"], 99),
                                 f["type"], f["line"]))
    return findings


def dedupe_findings(findings: list[dict]) -> list[dict]:
    """Merge duplicate findings (same type/value/source) across sources.

    The same value in *different* sources is kept per source on purpose:
    each location has to be cleaned up. Merging is by redacted value, so
    two distinct secrets sharing a 6-char prefix and length in one source
    would merge - the redacted form is all that survives analysis, by
    design, so this is a documented limitation.
    """
    merged: dict[tuple[str, str, str], dict] = {}
    for finding in findings:
        key = (finding["type"], finding["redacted"], finding["source"])
        existing = merged.get(key)
        if existing is None:
            merged[key] = dict(finding)
        else:
            existing["occurrences"] = existing.get("occurrences", 1) + \
                finding.get("occurrences", 1)
            existing["line"] = min(existing["line"], finding["line"])
    result = list(merged.values())
    result.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 99),
                               CONFIDENCE_ORDER.get(f.get("confidence"), 99),
                               f["type"], f["line"]))
    return result


def findings_at_or_above(findings: list[dict], severity: str) -> list[dict]:
    """Findings at ``severity`` or more severe (for --fail-on / CI)."""
    threshold = SEVERITY_ORDER[severity]
    return [finding for finding in findings
            if SEVERITY_ORDER.get(finding["severity"], 99) <= threshold]


def score(findings: list[dict]) -> tuple[int, str]:
    """Exposure score 0-100 (100 = clean) plus letter grade.

    Penalties are scaled by confidence so a low-confidence heuristic hit
    costs less than a distinctive vendor-format key.
    """
    value = 100.0
    for finding in findings:
        factor = _CONFIDENCE_FACTOR.get(finding.get("confidence"), 1.0)
        value -= SEVERITY_PENALTY.get(finding["severity"], 1) * factor
    value = max(0, round(value))
    grade = ("A" if value >= 90 else "B" if value >= 75 else
             "C" if value >= 60 else "D" if value >= 40 else "F")
    return value, grade
