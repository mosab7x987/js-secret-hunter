"""Analyze JavaScript text for exposed secrets and endpoints."""
from __future__ import annotations

import math
import re
from collections import Counter

from .patterns import PATTERNS

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_PENALTY = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 1}

_PLACEHOLDERS = (
    "example", "placeholder", "your-", "your_", "changeme", "change-me",
    "xxxx", "000000", "123456", "password123", "insert", "todo", "dummy",
    "sample", "test-test", "lorem",
)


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


def _is_placeholder(value: str) -> bool:
    lowered = value.lower()
    return any(marker in lowered for marker in _PLACEHOLDERS)


def analyze_text(text: str, source: str = "<inline>") -> list[dict]:
    """Return deduplicated, redacted findings for one JS source."""
    findings: list[dict] = []
    seen: set[tuple[str, str, str]] = set()
    lines = text.splitlines()
    # Precompute line start offsets for line-number lookup.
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

    for pattern in PATTERNS:
        for match in pattern.regex.finditer(text):
            secret = match.group("secret")
            entropy = round(shannon_entropy(secret), 2)
            if pattern.generic:
                # Heuristic patterns need entropy + placeholder filtering.
                if entropy < 3.0 or _is_placeholder(secret):
                    continue
            key = (pattern.name, secret, source)
            if key in seen:
                continue
            seen.add(key)
            findings.append({
                "type": pattern.name,
                "severity": pattern.severity,
                "description": pattern.description,
                "source": source,
                "line": line_number(match.start("secret")),
                "redacted": redact(secret),
                "entropy": entropy,
            })
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["type"], f["line"]))
    return findings


def score(findings: list[dict]) -> tuple[int, str]:
    """Exposure score 0-100 (100 = clean) plus letter grade."""
    value = 100
    for finding in findings:
        value -= SEVERITY_PENALTY.get(finding["severity"], 1)
    value = max(0, value)
    grade = ("A" if value >= 90 else "B" if value >= 75 else
             "C" if value >= 60 else "D" if value >= 40 else "F")
    return value, grade
