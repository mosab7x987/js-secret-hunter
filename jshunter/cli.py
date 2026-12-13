"""Command-line interface.

``scan`` a target URL, ``scan-local`` files/directories on disk,
``scan-git-history`` added lines in a local repository's commits,
``scan-staged`` the staged content of a local repository (what the
pre-commit hook runs), ``install-hook`` to explicitly install that
hook, or run the offline ``demo``. Exit codes: 0 = ran (and, with
``--fail-on``/``--check-baseline``, no failing finding), 1 =
fetch/report-write failure or a CI gate tripped, 2 =
usage/authorization/baseline/repository error.
"""
from __future__ import annotations

import argparse
import sys

from .analyzer import (ENTROPY_THRESHOLD_MAX, ENTROPY_THRESHOLD_MIN,
                       SEVERITY_ORDER, analyze_text, dedupe_findings,
                       findings_at_or_above)
from .baseline import (apply_baseline, compare_baseline, load_baseline,
                       write_baseline)
from .checksums import github_checksum_suffix
from .fetcher import fetch_js_sources
from .git_scan import (DEFAULT_MAX_COMMITS, DEFAULT_MAX_PATCH_BYTES,
                       configured_hooks_path, install_hook,
                       scan_git_history, scan_staged)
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


def _entropy_threshold(value: str) -> float:
    try:
        number = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"--entropy-threshold must be a number, got {value!r}") \
            from None
    if not ENTROPY_THRESHOLD_MIN <= number <= ENTROPY_THRESHOLD_MAX:
        raise argparse.ArgumentTypeError(
            f"--entropy-threshold must be between "
            f"{ENTROPY_THRESHOLD_MIN} and {ENTROPY_THRESHOLD_MAX} "
            "bits per character")
    return number


def _add_entropy_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--entropy-threshold", type=_entropy_threshold, metavar="BITS",
        help="override the generic high-entropy detector's threshold "
             "(bits/char, 3.0-6.0; default 4.5, or 4.3 for strings of "
             "40+ chars). Lower = more findings and more false "
             "positives; higher = fewer, possibly missing weaker "
             "secrets. Vendor patterns are unaffected")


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
    parser.add_argument("--check-baseline", metavar="FILE",
                        help="CI mode: suppress findings in this baseline "
                             "and exit 1 only if NEW findings remain "
                             "(any severity, or at/above --fail-on when "
                             "given); prints new/suppressed/stale counts")
    parser.add_argument("--fail-on", choices=list(SEVERITY_ORDER),
                        metavar="SEVERITY",
                        help="exit 1 if any kept finding is at this "
                             "severity or higher (critical|high|medium|"
                             "low|info); evaluated after baseline "
                             "suppression")
    _add_entropy_arg(parser)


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
    if getattr(args, "check_baseline", None):
        new = summary["results"]  # already reduced to new findings
        hits = findings_at_or_above(new, fail_on) if fail_on else new
        if hits:
            scope = f" at or above '{fail_on}' severity" if fail_on else ""
            print(f"Failing: {len(hits)} new finding(s){scope} not in "
                  "the baseline (--check-baseline).", file=sys.stderr)
            return 1
        return 0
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
    baseline_check = None
    chosen = [name for name in ("baseline", "write_baseline",
                                "check_baseline")
              if getattr(args, name, None)]
    if len(chosen) > 1:
        print("Error: --baseline, --write-baseline and --check-baseline "
              "cannot be combined; write a fresh baseline, then suppress "
              "or check with it on later runs.", file=sys.stderr)
        return None, 2
    if getattr(args, "write_baseline", None):
        try:
            count = write_baseline(args.write_baseline, findings)
        except OSError as exc:
            print(f"Error: could not write baseline: {exc}", file=sys.stderr)
            return None, 1
        notes.append(f"Baseline written to {args.write_baseline} "
                     f"({count} entries; no secrets stored)")
    elif getattr(args, "check_baseline", None):
        try:
            entries = load_baseline(args.check_baseline)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return None, 2
        comparison = compare_baseline(findings, entries)
        findings = comparison["new"]
        suppressed = comparison["suppressed_count"]
        baseline_check = {key: comparison[key] for key in
                          ("new_count", "suppressed_count", "stale_count",
                           "baseline_entries")}
        notes.append(
            f"Baseline check: {baseline_check['new_count']} new, "
            f"{suppressed} known (suppressed), "
            f"{baseline_check['stale_count']} stale baseline "
            "entr" + ("y" if baseline_check["stale_count"] == 1
                      else "ies"))
    elif getattr(args, "baseline", None):
        try:
            entries = load_baseline(args.baseline)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return None, 2
        findings, suppressed = apply_baseline(findings, entries)
    summary = summarize(findings, target, files_scanned,
                        suppressed=suppressed, notes=notes,
                        baseline_check=baseline_check)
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

    history = sub.add_parser(
        "scan-git-history", aliases=["git-history"],
        help="scan added lines in a local git repository's commit "
             "patches (no network)")
    history.add_argument("path", nargs="?", default=".",
                         help="repository directory (default: .)")
    history.add_argument("--max-commits", type=int,
                         default=DEFAULT_MAX_COMMITS,
                         help="max commits to scan, newest first "
                              f"(default {DEFAULT_MAX_COMMITS}, max 5000)")
    history.add_argument("--max-patch-bytes", type=int,
                         default=DEFAULT_MAX_PATCH_BYTES,
                         help="max patch bytes per commit; larger "
                              "patches are truncated and reported "
                              f"(default {DEFAULT_MAX_PATCH_BYTES})")
    history.add_argument("--all", action="store_true", dest="all_refs",
                         help="scan all refs, not just HEAD history")
    _add_report_args(history)

    staged = sub.add_parser(
        "scan-staged",
        help="scan staged (index) content of a local git repository; "
             "this is what the pre-commit hook runs")
    staged.add_argument("path", nargs="?", default=".",
                        help="repository directory (default: .)")
    staged.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES,
                        help=f"max staged files to read "
                             f"(default {DEFAULT_MAX_FILES})")
    staged.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES,
                        help="max bytes per staged file "
                             f"(default {DEFAULT_MAX_BYTES})")
    staged.add_argument("--fail-on", choices=list(SEVERITY_ORDER),
                        metavar="SEVERITY",
                        help="exit 1 if any staged finding is at this "
                             "severity or higher")
    _add_entropy_arg(staged)

    hook = sub.add_parser(
        "install-hook",
        help="explicitly install a pre-commit hook that scans staged "
             "content (never installed automatically)")
    hook.add_argument("path", nargs="?", default=".",
                      help="repository directory (default: .)")
    hook.add_argument("--force", action="store_true",
                      help="replace an existing pre-commit hook "
                           "(without this, an existing hook is never "
                           "overwritten)")
    hook.add_argument("--fail-on", choices=list(SEVERITY_ORDER),
                      default="high", metavar="SEVERITY",
                      help="severity at/above which the hook blocks the "
                           "commit (default high)")
    hook.add_argument("--command", dest="hook_command",
                      default="python3 -m jshunter",
                      help="how the hook invokes jshunter "
                           "(default 'python3 -m jshunter'; it must be "
                           "importable/runnable from the repository)")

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

    if args.command == "install-hook":
        # Check hooksPath before writing, so no git invocation happens
        # after the hook file is in place.
        hooks_path = configured_hooks_path(args.path)
        try:
            target = install_hook(args.path, force=args.force,
                                  fail_on=args.fail_on,
                                  command=args.hook_command)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        except OSError as exc:
            print(f"Error: could not write hook: {exc}", file=sys.stderr)
            return 1
        print(f"Pre-commit hook installed at {target} "
              f"(blocks commits with staged findings at or above "
              f"'{args.fail_on}'; remove the file to uninstall, "
              "`git commit --no-verify` bypasses it once)")
        if hooks_path:
            print(f"Warning: core.hooksPath is set to {hooks_path!r}, "
                  "so git will look for hooks there, not in "
                  ".git/hooks; unset it or move the hook file for it "
                  "to run.", file=sys.stderr)
        return 0

    if args.command in ("scan-git-history", "git-history"):
        try:
            result = scan_git_history(
                args.path, max_commits=args.max_commits,
                max_patch_bytes=args.max_patch_bytes,
                all_refs=args.all_refs,
                entropy_threshold=args.entropy_threshold)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        findings = sort_findings(result.findings)
        summary, code = _prepare(
            findings, f"git history: {args.path}", result.files_scanned,
            args, notes=result.notes())
        return code if summary is None else _emit(summary, args)

    if args.command == "scan-staged":
        try:
            result = scan_staged(
                args.path, max_files=args.max_files,
                max_bytes=args.max_bytes,
                entropy_threshold=args.entropy_threshold)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        findings = sort_findings(dedupe_findings(result.findings))
        summary = summarize(findings, f"staged: {args.path}",
                            result.files_scanned, notes=result.notes())
        return _emit(summary, args)

    if args.command == "demo":
        findings = analyze_text(SAMPLE_JS, source="demo-bundle.js",
                                entropy_threshold=args.entropy_threshold)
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
            findings.extend(analyze_text(
                text, source=label,
                entropy_threshold=args.entropy_threshold))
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
        findings.extend(analyze_text(
            text, source=source_url,
            entropy_threshold=args.entropy_threshold))
    findings = sort_findings(dedupe_findings(findings))
    summary, code = _prepare(findings, args.url, len(sources), args)
    return code if summary is None else _emit(summary, args)


if __name__ == "__main__":
    raise SystemExit(main())
