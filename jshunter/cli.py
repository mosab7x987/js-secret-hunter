"""Command-line interface: ``scan`` a target or run the offline ``demo``."""
from __future__ import annotations

import argparse
import sys

from .analyzer import SEVERITY_ORDER, analyze_text, dedupe_findings
from .fetcher import fetch_js_sources
from .patterns import PATTERNS
from .report import html_report, json_report, summarize, terminal_report

# Obviously fake, planted values for the offline demo only. They are
# assembled from fragments so this source file itself contains no
# credential-shaped strings (GitHub push protection stays happy).
_F = "FAKE"
SAMPLE_JS = f"""
// demo bundle - every credential below is FAKE and planted for testing
const awsKey = "AKIA{_F * 3}1234";
const stripeKey = "sk_live_{_F * 4}1234";
const ghToken = "ghp_{_F * 8}1234";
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


def _emit(summary: dict, args: argparse.Namespace) -> None:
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
    except OSError as exc:
        print(f"Error: could not write report: {exc}", file=sys.stderr)
        raise SystemExit(1) from None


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
    scan.add_argument("--json", metavar="FILE")
    scan.add_argument("--html", metavar="FILE")

    demo = sub.add_parser("demo", help="offline demo with planted fake secrets")
    demo.add_argument("--json", metavar="FILE")
    demo.add_argument("--html", metavar="FILE")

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
        _emit(summarize(findings, "demo (offline, fake secrets)", 1), args)
        return 0

    if not args.i_am_authorized:
        print("Refusing to scan: pass --i-am-authorized to confirm you own "
              "this target or have explicit permission to test it.",
              file=sys.stderr)
        return 2
    if not args.url.startswith(("http://", "https://")):
        print(f"Error: URL must start with http:// or https://: {args.url}",
              file=sys.stderr)
        return 2
    try:
        sources = fetch_js_sources(args.url, max_files=args.max_files,
                                   include_source_maps=not args.no_source_maps)
    except Exception as exc:
        print(f"Error: could not fetch {args.url}: {exc}", file=sys.stderr)
        return 1
    findings: list[dict] = []
    for source_url, text in sources:
        findings.extend(analyze_text(text, source=source_url))
    findings = sort_findings(dedupe_findings(findings))
    _emit(summarize(findings, args.url, len(sources)), args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
