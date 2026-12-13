"""Baseline / allowlist files: suppress already-known findings.

A baseline records, per finding, a truncated SHA-256 fingerprint plus
type, source, line and severity - never the secret itself, not even
redacted. Matching is on (fingerprint, type, source): the same value
in a different file is *not* suppressed, and renaming/moving a file
makes its findings resurface (the fail-safe direction). Line numbers
are recorded for humans but ignored when matching, so edits that shift
code up or down do not resurrect suppressed findings.

Version 2 (v1.5.0) entries must also carry:

* ``reason`` - why this finding is accepted (non-empty, one line);
* ``expires`` - an ISO ``YYYY-MM-DD`` date. The entry suppresses
  through that date inclusive (compared against the current UTC
  date); after it, the entry no longer suppresses anything, the
  finding resurfaces, and the expired entry is reported so it can be
  renewed deliberately or pruned. Writing a baseline requires both
  values and an expiry at most 366 days out, so an allowlist cannot
  silently become permanent.

Legacy version 1 files (no reason/expiry) still load and suppress -
backward compatibility - but every legacy entry is counted and
reported as such. Migration is one deliberate rewrite:
``--write-baseline FILE --baseline-reason "..." --baseline-expires
YYYY-MM-DD`` produces a version 2 file; hand-adding ``reason`` and
``expires`` to each entry and bumping ``"version"`` to 2 also works.
Version 2 entries missing a reason or expiry are rejected outright.

Caveat: a hash of a low-entropy value (a weak hard-coded password) can
be brute-forced offline by anyone who can read the baseline, since the
type and source needed to reproduce the fingerprint are stored next to
it. Treat baseline files as sensitive, and rotate real secrets instead
of baselining them where possible.
"""
from __future__ import annotations

import json
import os
import re
from datetime import date, datetime, timezone

BASELINE_VERSION = 2
LEGACY_BASELINE_VERSION = 1
MAX_BASELINE_DAYS = 366
MAX_REASON_LENGTH = 500
# A baseline is a small allowlist; refuse absurd files instead of
# loading them whole (v1.6.0).
MAX_BASELINE_BYTES = 10_000_000
_ENTRY_KEYS = ("fingerprint", "type", "source", "line", "severity")
_V2_ENTRY_KEYS = frozenset(_ENTRY_KEYS + ("reason", "expires"))
_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})
_FINGERPRINT = re.compile(r"^[0-9a-f]{16}$")
_DATE_SHAPE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _today(today: date | str | None) -> date:
    if today is None:
        return datetime.now(timezone.utc).date()
    if isinstance(today, str):
        return _parse_date(today, "today")
    return today


def _parse_date(value: object, what: str) -> date:
    if not isinstance(value, str) or not _DATE_SHAPE.match(value):
        raise ValueError(f"{what} must be an ISO date (YYYY-MM-DD), "
                         f"got {value!r}")
    try:
        return date.fromisoformat(value)
    except ValueError:
        raise ValueError(f"{what} is not a real calendar date: "
                         f"{value!r}") from None


def validate_reason(reason: object) -> str:
    """A baseline reason must be present, one line, and bounded."""
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError(
            "a non-empty baseline reason is required for every entry "
            "(--baseline-reason \"why this finding is accepted\")")
    cleaned = reason.strip()
    if len(cleaned) > MAX_REASON_LENGTH:
        raise ValueError(
            f"baseline reason must be at most {MAX_REASON_LENGTH} "
            "characters")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in cleaned):
        raise ValueError("baseline reason must be a single line of "
                         "printable text")
    return cleaned


def validate_expiry(expires: object,
                    today: date | str | None = None) -> str:
    """Validate a new entry's expiry: a real date, not past, <=366 days.

    Returns the normalized ``YYYY-MM-DD`` string. The bound exists so
    a baseline entry always comes back for review within a year.
    """
    expiry = _parse_date(expires, "baseline expiry (--baseline-expires)")
    current = _today(today)
    if expiry < current:
        raise ValueError(
            f"baseline expiry {expiry.isoformat()} is in the past; "
            "pick a future review date")
    if (expiry - current).days > MAX_BASELINE_DAYS:
        raise ValueError(
            f"baseline expiry must be at most {MAX_BASELINE_DAYS} days "
            "out, so entries are reviewed at least yearly")
    return expiry.isoformat()


def baseline_entries(findings: list[dict], *, reason: str, expires: str,
                     today: date | str | None = None) -> list[dict]:
    """Deterministic, deduplicated v2 baseline entries for ``findings``.

    ``reason`` and ``expires`` are mandatory and recorded on every
    entry (they may be hand-edited per entry afterwards).
    """
    cleaned_reason = validate_reason(reason)
    expiry = validate_expiry(expires, today=today)
    entries: dict[tuple[str, str, str], dict] = {}
    for finding in findings:
        key = (finding["fingerprint"], finding["type"], finding["source"])
        existing = entries.get(key)
        if existing is None:
            entry = {name: finding[name] for name in _ENTRY_KEYS}
            entry["reason"] = cleaned_reason
            entry["expires"] = expiry
            entries[key] = entry
        else:
            existing["line"] = min(existing["line"], finding["line"])
    return [entries[key] for key in sorted(
        entries, key=lambda k: (k[2], k[1], k[0]))]


def write_baseline(path: str, findings: list[dict], *, reason: str,
                   expires: str,
                   today: date | str | None = None) -> int:
    """Write a v2 baseline file for ``findings``; return entry count."""
    entries = baseline_entries(findings, reason=reason, expires=expires,
                               today=today)
    document = {"version": BASELINE_VERSION, "tool": "js-secret-hunter",
                "entries": entries}
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(document, indent=2) + "\n")
    return len(entries)


def _validate_entry(path: str, index: int, entry: object,
                    version: int) -> dict:
    where = f"baseline {path}: entry {index}"
    if not isinstance(entry, dict):
        raise ValueError(f"{where} must be an object")
    if version == BASELINE_VERSION:
        unknown = set(entry) - _V2_ENTRY_KEYS
        if unknown:
            raise ValueError(
                f"{where} has unknown key(s): "
                f"{', '.join(sorted(unknown))}")
        missing = [name for name in ("fingerprint", "type", "source",
                                     "reason", "expires")
                   if name not in entry]
        if missing:
            raise ValueError(
                f"{where} is missing {', '.join(missing)}; version 2 "
                "entries require a reason and an expiry date - "
                "rewrite the baseline with --write-baseline "
                "--baseline-reason/--baseline-expires to migrate")
    if not all(isinstance(entry.get(name), str) and entry[name]
               for name in ("fingerprint", "type", "source")):
        raise ValueError(
            f"{where} needs non-empty string fingerprint, type and "
            "source")
    if version == BASELINE_VERSION:
        if not _FINGERPRINT.match(entry["fingerprint"]):
            raise ValueError(
                f"{where}: fingerprint must be 16 lowercase hex "
                "characters (as written by --write-baseline)")
        try:
            entry = {**entry, "reason": validate_reason(entry["reason"])}
            _parse_date(entry["expires"], f"{where} expires")
        except ValueError as exc:
            raise ValueError(str(exc)) from None
        if "line" in entry and (not isinstance(entry["line"], int)
                                or isinstance(entry["line"], bool)
                                or entry["line"] < 1):
            raise ValueError(f"{where}: line must be a positive integer")
        if "severity" in entry and entry["severity"] not in _SEVERITIES:
            raise ValueError(
                f"{where}: severity must be one of "
                f"{', '.join(sorted(_SEVERITIES))}")
    return entry


def load_baseline(path: str) -> list[dict]:
    """Load and validate a baseline file (v2, or legacy v1).

    Raises ValueError with a human-readable message on any problem
    (missing file, invalid JSON, wrong shape or version, a v2 entry
    without reason/expiry) so the CLI can fail cleanly instead of
    scanning without suppression. Legacy v1 entries are returned with
    ``"legacy": True`` added in memory (never written back); they
    still suppress, but callers report them for migration.
    """
    try:
        if os.path.getsize(path) > MAX_BASELINE_BYTES:
            raise ValueError(
                f"baseline {path} is larger than {MAX_BASELINE_BYTES} "
                "bytes; refusing to load it")
        with open(path, encoding="utf-8") as handle:
            document = json.load(handle)
    except OSError as exc:
        raise ValueError(f"could not read baseline {path}: {exc}") from None
    except json.JSONDecodeError as exc:
        raise ValueError(f"baseline {path} is not valid JSON: {exc}") \
            from None
    if not isinstance(document, dict) \
            or isinstance(document.get("version"), bool) \
            or document.get("version") not in (LEGACY_BASELINE_VERSION,
                                               BASELINE_VERSION) \
            or not isinstance(document.get("entries"), list):
        raise ValueError(
            f"baseline {path}: expected an object with "
            f'"version": {BASELINE_VERSION} (or legacy '
            f'{LEGACY_BASELINE_VERSION}) and an "entries" list')
    version = document["version"]
    entries = []
    seen: set[tuple[str, str, str]] = set()
    for index, raw in enumerate(document["entries"]):
        entry = _validate_entry(path, index, raw, version)
        if version == LEGACY_BASELINE_VERSION:
            entry = {**entry, "legacy": True}
        else:
            key = (entry["fingerprint"], entry["type"], entry["source"])
            if key in seen:
                raise ValueError(
                    f"baseline {path}: entry {index} duplicates an "
                    "earlier entry (same fingerprint, type and source); "
                    "keep one entry per finding")
            seen.add(key)
        entries.append(entry)
    return entries


def _entry_key(entry: dict) -> tuple[str, str, str]:
    return (entry["fingerprint"], entry["type"], entry["source"])


def _is_expired(entry: dict, current: date) -> bool:
    expires = entry.get("expires")
    if expires is None:  # legacy v1: no expiry recorded
        return False
    return _parse_date(expires, "baseline entry expires") < current


def partition_entries(entries: list[dict],
                      today: date | str | None = None
                      ) -> tuple[list[dict], list[dict], list[dict]]:
    """Split entries into (active, expired, legacy) for ``today``.

    Active v2 entries are unexpired; expired entries suppress
    nothing; legacy v1 entries have no expiry and still suppress
    (reported separately so they get migrated).
    """
    current = _today(today)
    active, expired, legacy = [], [], []
    for entry in entries:
        if entry.get("legacy") or entry.get("expires") is None:
            legacy.append(entry)
        elif _is_expired(entry, current):
            expired.append(entry)
        else:
            active.append(entry)
    return active, expired, legacy


def _expired_report(expired: list[dict],
                    findings: list[dict]) -> list[dict]:
    current_keys = {(finding["fingerprint"], finding["type"],
                     finding["source"]) for finding in findings}
    return [{
        "fingerprint": entry["fingerprint"],
        "type": entry["type"],
        "source": entry["source"],
        "expires": entry["expires"],
        "reason": entry.get("reason", ""),
        "matched": _entry_key(entry) in current_keys,
    } for entry in expired]


def apply_baseline(findings: list[dict], entries: list[dict],
                   today: date | str | None = None
                   ) -> tuple[list[dict], int]:
    """Split findings into (kept, suppressed_count) using ``entries``.

    Expired entries do not suppress: their findings are kept (they
    resurface). Use :func:`compare_baseline` to also get the expired
    and legacy entry reports.
    """
    active, _expired, legacy = partition_entries(entries, today=today)
    suppressed_keys = {_entry_key(entry) for entry in active + legacy}
    kept = [finding for finding in findings
            if (finding["fingerprint"], finding["type"],
                finding["source"]) not in suppressed_keys]
    return kept, len(findings) - len(kept)


def compare_baseline(findings: list[dict], entries: list[dict],
                     today: date | str | None = None) -> dict:
    """CI-oriented comparison of current findings against a baseline.

    Returns the new (unbaselined) findings, how many known findings
    were suppressed, how many baseline entries are stale (active or
    legacy entries no longer matched by any current finding - the
    secret was removed or the file moved, so the entry can be pruned
    by rewriting the baseline), the expired entries (which suppressed
    nothing; ``matched`` says whether their finding resurfaced), and
    the legacy v1 entry count. Matching is the same
    fingerprint+type+source rule as :func:`apply_baseline`.
    """
    kept, suppressed = apply_baseline(findings, entries, today=today)
    active, expired, legacy = partition_entries(entries, today=today)
    current_keys = {(finding["fingerprint"], finding["type"],
                     finding["source"]) for finding in findings}
    stale = sum(1 for entry in active + legacy
                if _entry_key(entry) not in current_keys)
    expired_report = _expired_report(expired, findings)
    return {"new": kept, "new_count": len(kept),
            "suppressed_count": suppressed, "stale_count": stale,
            "baseline_entries": len(entries),
            "expired_count": len(expired_report),
            "expired_matched_count": sum(
                1 for entry in expired_report if entry["matched"]),
            "expired_entries": expired_report,
            "legacy_count": len(legacy)}
