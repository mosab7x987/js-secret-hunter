"""Terminal, JSON and dark-HTML reporting. Findings are always redacted."""
from __future__ import annotations

import html
import json
from collections import Counter

from .analyzer import score

_SEV_COLOR = {"critical": "#f87171", "high": "#fb923c", "medium": "#facc15",
              "low": "#38bdf8", "info": "#94a3b8"}


def summarize(findings: list[dict], target: str, files_scanned: int) -> dict:
    value, grade = score(findings)
    return {
        "target": target,
        "files_scanned": files_scanned,
        "findings": len(findings),
        "by_severity": dict(Counter(f["severity"] for f in findings)),
        "by_confidence": dict(Counter(f.get("confidence", "high")
                                       for f in findings)),
        "exposure_score": value,
        "grade": grade,
        "results": findings,
    }


def terminal_report(summary: dict) -> str:
    lines = [
        f"Target {summary['target']}  Files {summary['files_scanned']}  "
        f"Findings {summary['findings']}  "
        f"Exposure score {summary['exposure_score']}/100  Grade {summary['grade']}",
    ]
    for f in summary["results"]:
        extra = f", confidence {f.get('confidence', 'high')}"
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
