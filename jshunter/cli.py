"""Command-line interface.

``scan`` a target URL, ``scan-local`` files/directories on disk, or run
the offline ``demo``. Exit codes: 0 = ran (and, with ``--fail-on``, no
kept finding at/above the threshold), 1 = fetch/report-write failure
or ``--fail-on`` threshold met, 2 = usage/authorization/baseline error.
"""
from __future__ import annotations

import argparse
import sys

from .analyzer import (SEVERITY_ORDER, analyze_text, dedupe_findings,
                       findings_at_or_above)
from .baseline import apply_baseline, load_baseline, write_baseline
from .checksums import github_checksum_suffix
from .fetcher import fetch_js_sources
from .local_scan import (DEFAULT_MAX_BYTES, DEFAULT_MAX_FILES,
                         collect_local_sources)
from .patterns import PATTERNS
from .report import (html_report, json_report, sarif_report, summarize,
                     terminal_report)

# Obviously fake, planted values for the offline demo only. They are
# assembled from fragments so this source file itself contains no
# credential-shaped strings (GitHub push protection stays happy). The
# demo GitHub token's payload is FAKE text with a locally computed
# checksum suffix, so the demo shows a "checksum valid" verdict; it is
# still not a real credential - GitHub only honours tokens it issued.
_F = "FAKE"
_GH_PAYLOAD = _F * 7 + "12"  # 30 chars
_GH_TOKEN = f"ghp_{_GH_PAYLOAD}{github_checksum_suffix(_GH_PAYLOAD)}"
SAMPLE_JS = f"""
// demo bundle - every credential below is FAKE and planted for testing
const awsKey = "AKIA{_F * 3}1234";
const stripeKey = "sk_live_{_F * 4}1234";
const ghToken = "{_GH_TOKEN}";
const googleKey = "AIza{_F * 8}123";
const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlLWRlbW8iLCJleHAiOjE3MDAwMDAwMDB9.{_F}signature{_F}";
const slackHook = "https://hooks.slack.com/services/T{_F * 2}/B{_F * 2}/{_F * 5}1234";
const config = {{ api_key: "kX9$mQ2!vR7#zL4&pW8", password: "Tr0ub4dor&3-fake" }};
const oauthSecret = "GOCSPX-{_F * 7}";
const sessionToken = "xK9mQ2vR7zL4pW8nB3jH6tY1sD5fG0aZ";
const db = "mongodb+srv://demo:{_F}pass@cluster0.example.mongodb.net/app";
fetch("/api/v1/internal/users/export");
fetch("/admin/debug/config");
const bucket = "https://demo-assets.s3.eu-west-1.amazonaws.com/app.js";
"""


def sort_findings(findings: list[dict]) -> list[dict]:
    """Sort by real severity order, most severe first."""
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f["severity"], 99),
                                           f.get("type", ""), f.get("line", 0)))


def _add_report_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--json", metavar="FILE", help="write JSON report")
    parser.add_argument("--html", metavar="FILE", help="write HTML report")
    parser.add_argument("--sarif", metavar="FILE",
                        help="write SARIF 2.1.0 report (CI/code scanning)")
    parser.add_argument("--baseline", metavar="FILE",
                        help="suppress findings recorded in this baseline")
    parser.add_argument("--write-baseline", metavar="FILE",
                        help="write current findings to a baseline file "
                             "for later suppression (findings are still "
                             "reported; --fail-on is not triggered)")
    parser.add_argument("--fail-on", choices=list(SEVERITY_ORDER),
                        metavar="SEVERITY",
                        help="exit 1 if any kept finding is at this "
                             "severity or higher (critical|high|medium|"
                             "low|info); evaluated after baseline "
                             "suppression")


def _emit(summary: dict, args: argparse.Namespace) -> int:
    print(terminal_report(summary))
    try:
        if getattr(args, "json", None):
            with open(args.json, "w", encoding="utf-8") as fh:
                fh.write(json_report(summary))
            print(f"JSON report written to {args.json}")
        if getattr(args, "html", None):
            with open(args.html, "w", encoding="utf-8") as fh:
                fh.write(html_report(summary))
            print(f"HTML report written to {args.html}")
        if getattr(args, "sarif", None):
            with open(args.sarif, "w", encoding="utf-8") as fh:
                fh.write(sarif_report(summary))
            print(f"SARIF report written to {args.sarif}")
    except OSError as exc:
        print(f"Error: could not write report: {exc}", file=sys.stderr)
        return 1
    fail_on = getattr(args, "fail_on", None)
    if fail_on and not getattr(args, "write_baseline", None):
        hits = findings_at_or_above(summary["results"], fail_on)
        if hits:
            print(f"Failing: {len(hits)} finding(s) at or above "
                  f"'{fail_on}' severity (--fail-on).", file=sys.stderr)
            return 1
    return 0


def _prepare(findings: list[dict], target: str, files_scanned: int,
             args: argparse.Namespace,
             notes: list[str] | None = None) -> tuple[dict | None, int]:
    """Apply baseline handling and build the summary.

    Returns (summary, 0) or (None, exit_code) on a baseline error.
    """
    notes = list(notes or [])
    suppressed = 0
    if getattr(args, "baseline", None) and \
            getattr(args, "write_baseline", None):
        print("Error: --baseline and --write-baseline cannot be combined; "
              "write a fresh baseline, then suppress with it on later runs.",
              file=sys.stderr)
        return None, 2
    if getattr(args, "write_baseline", None):
        try:
            count = write_baseline(args.write_baseline, findings)
        except OSError as exc:
            print(f"Error: could not write baseline: {exc}", file=sys.stderr)
            return None, 1
        notes.append(f"Baseline written to {args.write_baseline} "
                     f"({count} entries; no secrets stored)")
    elif getattr(args, "baseline", None):
        try:
            entries = load_baseline(args.baseline)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return None, 2
        findings, suppressed = apply_baseline(findings, entries)
    summary = summarize(findings, target, files_scanned,
                        suppressed=suppressed, notes=notes)
    return summary, 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="jshunter",
        description="Hunt exposed secrets and internal endpoints in "
                    "JavaScript. Authorized testing only.")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan a page or .js URL")
    scan.add_argument("url")
    scan.add_argument("--i-am-authorized", action="store_true",
                      help="confirm you own or may test this target")
    scan.add_argument("--max-files", type=int, default=50)
    scan.add_argument("--no-source-maps", action="store_true",
                      help="do not follow same-origin source maps")
    _add_report_args(scan)

    local = sub.add_parser(
        "scan-local", aliases=["local"],
        help="scan local files/directories (no network)")
    local.add_argument("paths", nargs="+", metavar="PATH",
                       help="file(s) or directory(ies) to scan; directories "
                            "are walked for JS/TS/JSON/HTML/.map files, "
                            "skipping node_modules/.git/hidden dirs")
    local.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES,
                       help=f"max files to read (default {DEFAULT_MAX_FILES})")
    local.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES,
                       help="max bytes per file "
                            f"(default {DEFAULT_MAX_BYTES})")
    local.add_argument("--include-vendored", action="store_true",
                       help="also scan node_modules/.git/hidden directories")
    _add_report_args(local)

    demo = sub.add_parser("demo", help="offline demo with planted fake secrets")
    _add_report_args(demo)

    sub.add_parser("list", help="list the pattern library")

    args = parser.parse_args(argv)

    if args.command == "list":
        for pattern in PATTERNS:
            print(f"[{pattern.severity:8}] {pattern.name} - {pattern.description}")
        print("[medium  ] Generic High-Entropy String - heuristic detector "
              "(quoted strings, hash/UUID/URL exclusions, low/medium "
              "confidence)")
        print(f"\n{len(PATTERNS)} patterns + 1 entropy detector")
        return 0

    if args.command == "demo":
        findings = analyze_text(SAMPLE_JS, source="demo-bundle.js")
        summary, code = _prepare(findings, "demo (offline, fake secrets)",
                                 1, args)
        return code if summary is None else _emit(summary, args)

    if args.command in ("scan-local", "local"):
        try:
            collected = collect_local_sources(
                args.paths, max_files=args.max_files,
                max_bytes=args.max_bytes,
                include_vendored=args.include_vendored)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        findings = []
        for label, text in collected.sources:
            findings.extend(analyze_text(text, source=label))
        findings = sort_findings(dedupe_findings(findings))
        target = "local: " + ", ".join(args.paths)
        summary, code = _prepare(findings, target, collected.files_scanned,
                                 args, notes=collected.notes())
        return code if summary is None else _emit(summary, args)

    if not args.i_am_authorized:
        print("Refusing to scan: pass --i-am-authorized to confirm you own "
              "this target or have explicit permission to test it.",
              file=sys.stderr)
        return 2
    if not args.url.startswith(("http://", "https://")):
        print(f"Error: URL must start with http:// or https://: {args.url}",
              file=sys.stderr)
        return 2
    if args.max_files < 1:
        print("Error: --max-files must be positive", file=sys.stderr)
        return 2
    try:
        sources = fetch_js_sources(args.url, max_files=args.max_files,
                                   include_source_maps=not args.no_source_maps)
    except Exception as exc:
        print(f"Error: could not fetch {args.url}: {exc}", file=sys.stderr)
        return 1
    findings = []
    for source_url, text in sources:
        findings.extend(analyze_text(text, source=source_url))
    findings = sort_findings(dedupe_findings(findings))
    summary, code = _prepare(findings, args.url, len(sources), args)
    return code if summary is None else _emit(summary, args)


if __name__ == "__main__":
    raise SystemExit(main())
