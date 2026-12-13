"""Terminal, JSON, SARIF and interactive dark-HTML reporting.

Findings are always redacted; no report format contains the secret
itself (SARIF messages carry only the redacted prefix, and no source
snippet is ever emitted). The HTML report is a single self-contained
file: inline CSS/JS only, no external resources, with client-side
filtering by severity and confidence plus text search. Every
finding-derived value is HTML-escaped, including inside attributes,
and the filter script reads only ``data-*`` attributes / text
content - it never injects finding data as markup.

The JSON report carries ``schema_version`` (an integer, currently 1):
it is bumped only when the JSON shape changes incompatibly, so
consumers can pin to it instead of guessing from the tool version.
"""
from __future__ import annotations

import html
import json
import re
import urllib.parse
from collections import Counter

from . import __version__
from .analyzer import apply_confidence_tier, score
from .patterns import PATTERNS

_SEV_COLOR = {"critical": "#f87171", "high": "#fb923c", "medium": "#facc15",
              "low": "#38bdf8", "info": "#94a3b8"}
JSON_SCHEMA_VERSION = 1


def summarize(findings: list[dict], target: str, files_scanned: int,
              suppressed: int = 0, notes: list[str] | None = None,
              baseline_check: dict | None = None,
              baseline_expired: list[dict] | None = None,
              baseline_legacy: int = 0) -> dict:
    # Copy before backfilling the unified confidence tier so callers'
    # finding dicts are not mutated; additive fields only, so
    # schema_version stays 1.
    findings = apply_confidence_tier([dict(f) for f in findings])
    value, grade = score(findings)
    summary = {
        "schema_version": JSON_SCHEMA_VERSION,
        "tool_version": __version__,
        "target": target,
        "files_scanned": files_scanned,
        "findings": len(findings),
        "suppressed": suppressed,
        "by_severity": dict(Counter(f["severity"] for f in findings)),
        "by_confidence": dict(Counter(f.get("confidence", "high")
                                       for f in findings)),
        "by_confidence_tier": dict(Counter(f["confidence_tier"]
                                            for f in findings)),
        "exposure_score": value,
        "grade": grade,
        "notes": notes or [],
        "results": findings,
    }
    if baseline_check is not None:
        summary["baseline_check"] = baseline_check
    if baseline_expired:
        # Expired allowlist entries suppressed nothing; listed (type,
        # source, expiry, reason - never a secret) for renewal/pruning.
        summary["baseline_expired_entries"] = baseline_expired
    if baseline_legacy:
        summary["baseline_legacy_entries"] = baseline_legacy
    return summary


def terminal_report(summary: dict) -> str:
    apply_confidence_tier(summary["results"])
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
        extra = (f", confidence {f.get('confidence', 'high')}"
                 f", tier {f.get('confidence_tier', 'needs-review')}")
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
    apply_confidence_tier(summary["results"])
    results = []
    for f in summary["results"]:
        message = (f"{f['type']} exposed in client-side code "
                   f"({f['redacted']}, confidence "
                   f"{f.get('confidence', 'high')}, tier "
                   f"{f.get('confidence_tier', 'needs-review')}")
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
                "confidence_tier": f.get("confidence_tier",
                                         "needs-review"),
                "confidence_reason": f.get("confidence_reason", ""),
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


def _esc(value: object) -> str:
    """Escape any finding-derived value for HTML text/attributes."""
    return html.escape(str(value), quote=True)


def html_report(summary: dict) -> str:
    """Self-contained interactive HTML report (no external resources).

    Inline CSS/JS only. Filters: severity, confidence, confidence tier, free-text
    search over type/source/redacted value/description. All values
    are escaped (attributes included); secrets appear only in their
    redacted form, exactly as in every other report.
    """
    apply_confidence_tier(summary["results"])
    rows = []
    for f in summary["results"]:
        severity = str(f.get("severity", "info"))
        confidence = str(f.get("confidence", "high"))
        tier = str(f.get("confidence_tier", "needs-review"))
        search_text = " ".join(str(f.get(name, "")) for name in
                               ("type", "source", "redacted",
                                "description", "severity",
                                "confidence", "confidence_tier",
                                "confidence_reason")).lower()
        detail = (_esc(confidence) + ", tier " + _esc(tier)
                  + "<br><small>" + _esc(f.get("confidence_reason", ""))
                  + "</small>")
        if f.get("checksum"):
            detail += ", checksum " + _esc(f["checksum"])
        if f.get("context_signal"):
            detail += ", context " + _esc(f["context_signal"])
        if f.get("occurrences", 1) > 1:
            detail += " x" + _esc(f["occurrences"])
        if f.get("commit"):
            detail += ", commit " + _esc(f["commit"])
        rows.append(
            f'<tr data-severity="{_esc(severity)}" '
            f'data-confidence="{_esc(confidence)}" '
            f'data-confidence-tier="{_esc(tier)}" '
            f'data-search="{_esc(search_text)}">'
            f"<td style='color:{_SEV_COLOR.get(severity, '#e2e8f0')};"
            f"font-weight:700'>{_esc(severity.upper())}</td>"
            f"<td>{_esc(f.get('type', ''))}</td>"
            f"<td><code>{_esc(f.get('redacted', ''))}</code></td>"
            f"<td>{_esc(f.get('source', ''))}:{_esc(f.get('line', ''))}</td>"
            f"<td>{_esc(f.get('entropy', ''))}</td>"
            f"<td>{detail}</td>"
            f"<td>{_esc(f.get('description', ''))}</td></tr>")
    body_rows = "\n".join(rows) or \
        "<tr><td colspan='7'>No findings.</td></tr>"
    notes = summary.get("notes") or []
    notes_html = ""
    if notes:
        items = "".join(f"<li>{_esc(note)}</li>" for note in notes)
        notes_html = f"<ul class='notes'>{items}</ul>"
    expired = summary.get("baseline_expired_entries") or []
    expired_html = ""
    if expired:
        items = "".join(
            "<li>{} in {} - expired {} (reason: {}){}</li>".format(
                _esc(entry.get("type", "")), _esc(entry.get("source", "")),
                _esc(entry.get("expires", "")),
                _esc(entry.get("reason", "")),
                "; finding resurfaced" if entry.get("matched") else "")
            for entry in expired)
        expired_html = ("<h2>Expired baseline entries (no longer "
                        f"suppressing)</h2><ul class='notes'>{items}</ul>")
    severity_options = "".join(
        f'<option value="{name}">{name}</option>'
        for name in ("critical", "high", "medium", "low", "info"))
    confidence_options = "".join(
        f'<option value="{name}">{name}</option>'
        for name in ("high", "medium", "low"))
    tier_options = "".join(
        f'<option value="{name}">{name}</option>'
        for name in ("confirmed", "likely", "needs-review"))
    total = len(summary["results"])
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>JS Secret Hunter report</title>
<style>
body{{background:#0f172a;color:#e2e8f0;font-family:system-ui,Arial,sans-serif;margin:2rem}}
h1{{color:#5eead4}} code{{color:#fda4af}}
table{{border-collapse:collapse;width:100%}}
th,td{{border:1px solid #334155;padding:.5rem;text-align:left;vertical-align:top}}
th{{background:#134e4a}}
.score{{font-size:1.4rem;font-weight:800}}
.controls{{display:flex;flex-wrap:wrap;gap:1rem;align-items:end;margin:1rem 0}}
.controls label{{display:flex;flex-direction:column;gap:.25rem;font-size:.9rem}}
.controls select,.controls input,.controls button{{background:#1e293b;color:#e2e8f0;border:1px solid #475569;border-radius:.375rem;padding:.45rem .6rem}}
.controls button{{cursor:pointer}}
.notes{{color:#cbd5e1}}
#no-results{{display:none;color:#facc15}}
</style></head><body>
<h1>🕵️ JS Secret Hunter</h1>
<p>Target: <code>{_esc(summary['target'])}</code> ·
Files scanned: {_esc(summary['files_scanned'])} ·
Findings: {_esc(summary['findings'])} ·
Suppressed (baseline): {_esc(summary.get('suppressed', 0))}</p>
<p class="score">Exposure score {_esc(summary['exposure_score'])}/100 ·
Grade {_esc(summary['grade'])}</p>
{notes_html}
{expired_html}
<div class="controls">
<label>Severity
<select id="filter-severity">
<option value="">all severities</option>{severity_options}
</select></label>
<label>Confidence
<select id="filter-confidence">
<option value="">all confidences</option>{confidence_options}
</select></label>
<label>Confidence tier
<select id="filter-tier">
<option value="">all tiers</option>{tier_options}
</select></label>
<label>Search
<input id="filter-search" type="search"
 placeholder="type, file, description..."></label>
<button id="filter-reset" type="button">Reset filters</button>
<span id="filter-count" aria-live="polite">Showing {total} of {total}</span>
</div>
<table><thead><tr><th>Severity</th><th>Type</th><th>Redacted value</th>
<th>Location</th><th>Entropy</th><th>Confidence</th>
<th>Why it matters</th></tr></thead>
<tbody id="findings-body">
{body_rows}
</tbody></table>
<p id="no-results">No findings match the current filters.</p>
<p>Values are redacted to a short prefix. Rotate any real secret found and
move it server-side. Only scan systems you are authorized to test.</p>
<script>
(function () {{
  var severity = document.getElementById("filter-severity");
  var confidence = document.getElementById("filter-confidence");
  var tier = document.getElementById("filter-tier");
  var search = document.getElementById("filter-search");
  var reset = document.getElementById("filter-reset");
  var count = document.getElementById("filter-count");
  var empty = document.getElementById("no-results");
  var rows = Array.prototype.slice.call(
    document.querySelectorAll("#findings-body tr[data-severity]"));
  function apply() {{
    var query = search.value.trim().toLowerCase();
    var shown = 0;
    rows.forEach(function (row) {{
      var visible =
        (!severity.value || row.dataset.severity === severity.value) &&
        (!confidence.value ||
          row.dataset.confidence === confidence.value) &&
        (!tier.value || row.dataset.confidenceTier === tier.value) &&
        (!query || row.dataset.search.indexOf(query) !== -1);
      row.style.display = visible ? "" : "none";
      if (visible) {{ shown += 1; }}
    }});
    count.textContent = "Showing " + shown + " of " + rows.length;
    empty.style.display = shown === 0 && rows.length > 0 ? "block" : "none";
  }}
  severity.addEventListener("change", apply);
  confidence.addEventListener("change", apply);
  tier.addEventListener("change", apply);
  search.addEventListener("input", apply);
  reset.addEventListener("click", function () {{
    severity.value = "";
    confidence.value = "";
    tier.value = "";
    search.value = "";
    apply();
  }});
  apply();
}})();
</script>
</body></html>"""
