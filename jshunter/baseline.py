"""Baseline / allowlist files: suppress already-known findings.

A baseline records, per finding, a truncated SHA-256 fingerprint plus
type, source, line and severity - never the secret itself, not even
redacted. Matching is on (fingerprint, type, source): the same value
in a different file is *not* suppressed, and renaming/moving a file
makes its findings resurface (the fail-safe direction). Line numbers
are recorded for humans but ignored when matching, so edits that shift
code up or down do not resurrect suppressed findings.

Caveat: a hash of a low-entropy value (a weak hard-coded password) can
be brute-forced offline by anyone who can read the baseline, since the
type and source needed to reproduce the fingerprint are stored next to
it. Treat baseline files as sensitive, and rotate real secrets instead
of baselining them where possible.
"""
from __future__ import annotations

import json

BASELINE_VERSION = 1
_ENTRY_KEYS = ("fingerprint", "type", "source", "line", "severity")


def baseline_entries(findings: list[dict]) -> list[dict]:
    """Deterministic, deduplicated baseline entries for ``findings``."""
    entries: dict[tuple[str, str, str], dict] = {}
    for finding in findings:
        key = (finding["fingerprint"], finding["type"], finding["source"])
        existing = entries.get(key)
        if existing is None:
            entries[key] = {name: finding[name] for name in _ENTRY_KEYS}
        else:
            existing["line"] = min(existing["line"], finding["line"])
    return [entries[key] for key in sorted(
        entries, key=lambda k: (k[2], k[1], k[0]))]


def write_baseline(path: str, findings: list[dict]) -> int:
    """Write a baseline file for ``findings``; return the entry count."""
    entries = baseline_entries(findings)
    document = {"version": BASELINE_VERSION, "tool": "js-secret-hunter",
                "entries": entries}
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(document, indent=2) + "\n")
    return len(entries)


def load_baseline(path: str) -> list[dict]:
    """Load and validate a baseline file.

    Raises ValueError with a human-readable message on any problem
    (missing file, invalid JSON, wrong shape or version) so the CLI
    can fail cleanly instead of scanning without suppression.
    """
    try:
        with open(path, encoding="utf-8") as handle:
            document = json.load(handle)
    except OSError as exc:
        raise ValueError(f"could not read baseline {path}: {exc}") from None
    except json.JSONDecodeError as exc:
        raise ValueError(f"baseline {path} is not valid JSON: {exc}") \
            from None
    if not isinstance(document, dict) \
            or document.get("version") != BASELINE_VERSION \
            or not isinstance(document.get("entries"), list):
        raise ValueError(
            f"baseline {path}: expected an object with "
            f'"version": {BASELINE_VERSION} and an "entries" list')
    entries = []
    for index, entry in enumerate(document["entries"]):
        if not isinstance(entry, dict) or not all(
                isinstance(entry.get(name), str)
                for name in ("fingerprint", "type", "source")):
            raise ValueError(
                f"baseline {path}: entry {index} needs string "
                "fingerprint, type and source")
        entries.append(entry)
    return entries


def apply_baseline(findings: list[dict],
                   entries: list[dict]) -> tuple[list[dict], int]:
    """Split findings into (kept, suppressed_count) using ``entries``."""
    suppressed_keys = {(entry["fingerprint"], entry["type"],
                        entry["source"]) for entry in entries}
    kept = [finding for finding in findings
            if (finding["fingerprint"], finding["type"],
                finding["source"]) not in suppressed_keys]
    return kept, len(findings) - len(kept)


def compare_baseline(findings: list[dict], entries: list[dict]) -> dict:
    """CI-oriented comparison of current findings against a baseline.

    Returns the new (unbaselined) findings, how many known findings
    were suppressed, and how many baseline entries are stale (no
    longer matched by any current finding - the secret was removed or
    the file moved, so the entry can be pruned by rewriting the
    baseline). Matching is the same fingerprint+type+source rule as
    :func:`apply_baseline`.
    """
    kept, suppressed = apply_baseline(findings, entries)
    current_keys = {(finding["fingerprint"], finding["type"],
                     finding["source"]) for finding in findings}
    stale = sum(1 for entry in entries
                if (entry["fingerprint"], entry["type"],
                    entry["source"]) not in current_keys)
    return {"new": kept, "new_count": len(kept),
            "suppressed_count": suppressed, "stale_count": stale,
            "baseline_entries": len(entries)}
