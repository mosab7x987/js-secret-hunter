"""Terminal, JSON, SARIF and dark-HTML reporting.

Findings are always redacted; no report format contains the secret
itself (SARIF messages carry only the redacted prefix, and no source
snippet is ever emitted).
"""
from __future__ import annotations

import html
import json
import re
import urllib.parse
from collections import Counter

from . import __version__
from .analyzer import score
from .patterns import PATTERNS

_SEV_COLOR = {"critical": "#f87171", "high": "#fb923c", "medium": "#facc15",
              "low": "#38bdf8", "info": "#94a3b8"}


def summarize(findings: list[dict], target: str, files_scanned: int,
              suppressed: int = 0, notes: list[str] | None = None,
              baseline_check: dict | None = None) -> dict:
    value, grade = score(findings)
    summary = {
        "target": target,
        "files_scanned": files_scanned,
        "findings": len(findings),
        "suppressed": suppressed,
        "by_severity": dict(Counter(f["severity"] for f in findings)),
        "by_confidence": dict(Counter(f.get("confidence", "high")
                                       for f in findings)),
        "exposure_score": value,
        "grade": grade,
        "notes": notes or [],
        "results": findings,
    }
    if baseline_check is not None:
        summary["baseline_check"] = baseline_check
    return summary


def terminal_report(summary: dict) -> str:
    header = (
        f"Target {summary['target']}  Files {summary['files_scanned']}  "
        f"Findings {summary['findings']}  "
        f"Exposure score {summary['exposure_score']}/100  "
        f"Grade {summary['grade']}")
    if summary.get("suppressed"):
        header += f"  Suppressed {summary['suppressed']} (baseline)"
    lines = [header]
    lines.extend(summary.get("notes") or [])
    for f in summary["results"]:
        extra = f", confidence {f.get('confidence', 'high')}"
        if f.get("commit"):
            extra += f", commit {f['commit']}"
        if f.get("checksum"):
            extra += f", checksum {f['checksum']}"
        if f.get("occurrences", 1) > 1:
            extra += f", x{f['occurrences']}"
        if f.get("jwt_expired") is True:
            extra += f", JWT expired {f['jwt_expires_at']}"
        elif f.get("jwt_expired") is False:
            extra += f", JWT expires {f['jwt_expires_at']}"
        lines.append(
            f"[{f['severity'].upper():8}] {f['type']} - {f['redacted']} "
            f"({f['source']}:{f['line']}, entropy {f['entropy']}{extra})")
    if not summary["results"]:
        lines.append("No exposed secrets or internal endpoints found.")
    return "\n".join(lines)


def json_report(summary: dict) -> str:
    return json.dumps(summary, indent=2)


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning",
                "low": "note", "info": "note"}
_ENTROPY_RULE = (
    "Generic High-Entropy String", "medium",
    "Quoted high-entropy string with no vendor format; heuristic only - "
    "verify manually, it may be a hash, ID or public token.")


def _rule_id(type_: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", type_.lower()).strip("-")


def _sarif_rules() -> list[dict]:
    rules = []
    catalogue = [(p.name, p.severity, p.description) for p in PATTERNS]
    catalogue.append(_ENTROPY_RULE)
    for name, severity, description in catalogue:
        rules.append({
            "id": _rule_id(name),
            "name": re.sub(r"[^A-Za-z0-9]+", "", name),
            "shortDescription": {"text": name},
            "fullDescription": {"text": description},
            "defaultConfiguration": {"level": _SARIF_LEVEL[severity]},
            "properties": {"severity": severity,
                           "tags": ["security", "secret-exposure"]},
        })
    return rules


def _artifact_uri(source: str) -> str:
    if source.startswith(("http://", "https://")):
        return source
    return urllib.parse.quote(source, safe="/._-~#")


def sarif_report(summary: dict) -> str:
    """SARIF 2.1.0 log for CI/code-scanning upload.

    Messages contain only the redacted prefix, never the secret, and
    regions carry a line number with no snippet. The finding
    fingerprint is exposed as a partialFingerprint so consumers can
    track results across runs.
    """
    results = []
    for f in summary["results"]:
        message = (f"{f['type']} exposed in client-side code "
                   f"({f['redacted']}, confidence "
                   f"{f.get('confidence', 'high')}")
        if f.get("checksum"):
            message += f", checksum {f['checksum']}"
        message += "). " + f["description"]
        result = {
            "ruleId": _rule_id(f["type"]),
            "level": _SARIF_LEVEL.get(f["severity"], "warning"),
            "message": {"text": message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": _artifact_uri(f["source"])},
                    "region": {"startLine": max(1, f["line"])},
                },
            }],
            "properties": {
                "severity": f["severity"],
                "confidence": f.get("confidence", "high"),
                "entropy": f["entropy"],
                "occurrences": f.get("occurrences", 1),
            },
        }
        if f.get("checksum"):
            result["properties"]["checksum"] = f["checksum"]
        if f.get("commit"):
            result["properties"]["commit"] = f["commit"]
        if f.get("fingerprint"):
            result["partialFingerprints"] = {
                "jshunterFingerprint/v1": f["fingerprint"]}
        results.append(result)
    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "JS Secret Hunter",
                "version": __version__,
                "informationUri":
                    "https://github.com/mosab7x987/js-secret-hunter",
                "rules": _sarif_rules(),
            }},
            "results": results,
            "properties": {
                "target": summary["target"],
                "filesScanned": summary["files_scanned"],
                "suppressed": summary.get("suppressed", 0),
                "exposureScore": summary["exposure_score"],
                "grade": summary["grade"],
            },
        }],
    }
    return json.dumps(document, indent=2)


def html_report(summary: dict) -> str:
    rows = "\n".join(
        "<tr>"
        f"<td style='color:{_SEV_COLOR[f['severity']]};font-weight:700'>"
        f"{html.escape(f['severity'].upper())}</td>"
        f"<td>{html.escape(f['type'])}</td>"
        f"<td><code>{html.escape(f['redacted'])}</code></td>"
        f"<td>{html.escape(f['source'])}:{f['line']}</td>"
        f"<td>{f['entropy']}</td>"
        f"<td>{html.escape(f.get('confidence', 'high'))}"
        f"{', checksum ' + html.escape(f['checksum']) if f.get('checksum') else ''}"
        f"{' x' + str(f['occurrences']) if f.get('occurrences', 1) > 1 else ''}</td>"
        f"<td>{html.escape(f['description'])}</td></tr>"
        for f in summary["results"]) or \
        "<tr><td colspan='7'>No findings.</td></tr>"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>JS Secret Hunter report</title>
<style>
body{{background:#0f172a;color:#e2e8f0;font-family:system-ui,Arial,sans-serif;margin:2rem}}
h1{{color:#5eead4}} code{{color:#fda4af}}
table{{border-collapse:collapse;width:100%}}
th,td{{border:1px solid #334155;padding:.5rem;text-align:left;vertical-align:top}}
th{{background:#134e4a}}
.score{{font-size:1.4rem;font-weight:800}}
</style></head><body>
<h1>🕵️ JS Secret Hunter</h1>
<p>Target: <code>{html.escape(summary['target'])}</code> ·
Files scanned: {summary['files_scanned']} ·
Findings: {summary['findings']}</p>
<p class="score">Exposure score {summary['exposure_score']}/100 ·
Grade {summary['grade']}</p>
<table><tr><th>Severity</th><th>Type</th><th>Redacted value</th>
<th>Location</th><th>Entropy</th><th>Confidence</th><th>Why it matters</th></tr>
{rows}</table>
<p>Values are redacted to a short prefix. Rotate any real secret found and
move it server-side. Only scan systems you are authorized to test.</p>
</body></html>"""
