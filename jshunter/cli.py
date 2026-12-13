"""Command-line interface.

``scan`` a target URL, ``scan-local`` files/directories on disk,
``scan-git-history`` added lines in a local repository's commits,
``scan-staged`` the staged content of a local repository (what the
pre-commit hook runs), ``install-hook`` to explicitly install that
hook, or run the offline ``demo``. Scan commands accept an explicit
``--config FILE`` TOML file for common options (never auto-discovered;
command-line flags override it). Writing a baseline requires
``--baseline-reason`` and ``--baseline-expires``. Exit codes: 0 = ran
(and, with ``--fail-on``/``--check-baseline``, no failing finding),
1 = fetch/report-write failure or a CI gate tripped, 2 =
usage/authorization/baseline/config/repository error.
"""
from __future__ import annotations

import argparse
import sys

from .analyzer import (ENTROPY_THRESHOLD_MAX, ENTROPY_THRESHOLD_MIN,
                       SEVERITY_ORDER, analyze_text, dedupe_findings,
                       findings_at_or_above)
from .baseline import (compare_baseline, load_baseline, validate_expiry,
                       validate_reason, write_baseline)
from .checksums import github_checksum_suffix
from .config import check_config_applies, load_config
from .fetcher import (DEFAULT_MAX_BYTES as FETCH_DEFAULT_MAX_BYTES,
                      DEFAULT_TIMEOUT as FETCH_DEFAULT_TIMEOUT,
                      fetch_js_sources, validate_fetch_limits)
from .git_scan import (DEFAULT_MAX_COMMITS, DEFAULT_MAX_PATCH_BYTES,
                       DEFAULT_TIMEOUT as GIT_DEFAULT_TIMEOUT,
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


def _add_config_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--config", metavar="FILE",
        help="TOML config file with common options under a [jshunter] "
             "table (strictly validated; only loaded when named here, "
             "never auto-discovered; command-line flags override it; "
             "requires Python 3.11+)")


def _add_timeout_arg(parser: argparse.ArgumentParser, default: float,
                     ceiling: float, what: str) -> None:
    parser.add_argument(
        "--timeout", type=float, default=None, metavar="SECONDS",
        help=f"per-{what} timeout in seconds (default {default:g}, "
             f"max {ceiling:g}); there is no whole-scan wall-clock "
             "limit, so worst case grows with the file/commit caps")


def _add_report_args(parser: argparse.ArgumentParser) -> None:
    _add_config_arg(parser)
    parser.add_argument("--json", metavar="FILE", help="write JSON report")
    parser.add_argument("--html", metavar="FILE",
                        help="write interactive HTML report (standalone, "
                             "no external resources)")
    parser.add_argument("--sarif", metavar="FILE",
                        help="write SARIF 2.1.0 report (CI/code scanning)")
    parser.add_argument("--baseline", metavar="FILE",
                        help="suppress findings recorded in this baseline "
                             "(expired entries suppress nothing and are "
                             "reported)")
    parser.add_argument("--write-baseline", metavar="FILE",
                        help="write current findings to a baseline file "
                             "for later suppression (findings are still "
                             "reported; --fail-on is not triggered; "
                             "requires --baseline-reason and "
                             "--baseline-expires)")
    parser.add_argument("--baseline-reason", metavar="TEXT",
                        help="why the baselined findings are accepted; "
                             "recorded on every entry (required with "
                             "--write-baseline)")
    parser.add_argument("--baseline-expires", metavar="YYYY-MM-DD",
                        help="date the baseline entries stop suppressing "
                             "(required with --write-baseline; at most "
                             "366 days out, valid through that date "
                             "inclusive, UTC)")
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
    baseline_expired: list[dict] = []
    baseline_legacy = 0
    chosen = [name for name in ("baseline", "write_baseline",
                                "check_baseline")
              if getattr(args, name, None)]
    if len(chosen) > 1:
        print("Error: --baseline, --write-baseline and --check-baseline "
              "cannot be combined; write a fresh baseline, then suppress "
              "or check with it on later runs.", file=sys.stderr)
        return None, 2

    def report_baseline_state(comparison: dict) -> None:
        """Surface expired/legacy entries in notes + summary fields."""
        nonlocal baseline_expired, baseline_legacy
        baseline_expired = comparison["expired_entries"]
        baseline_legacy = comparison["legacy_count"]
        if baseline_expired:
            shown = "; ".join(
                f"{entry['type']} in {entry['source']} "
                f"(expired {entry['expires']})"
                for entry in baseline_expired[:10])
            if len(baseline_expired) > 10:
                shown += f"; and {len(baseline_expired) - 10} more"
            notes.append(
                f"Baseline: {len(baseline_expired)} expired "
                "entr" + ("y" if len(baseline_expired) == 1 else "ies")
                + " no longer suppress findings "
                f"({comparison['expired_matched_count']} matched "
                f"current findings and resurfaced): {shown}. Renew "
                "deliberately or prune them.")
        if baseline_legacy:
            notes.append(
                f"Baseline: {baseline_legacy} legacy v1 "
                "entr" + ("y" if baseline_legacy == 1 else "ies")
                + " without reason/expiry still suppress; migrate by "
                "rewriting with --write-baseline --baseline-reason "
                "\"...\" --baseline-expires YYYY-MM-DD")

    if getattr(args, "write_baseline", None):
        try:
            count = write_baseline(
                args.write_baseline, findings,
                reason=args.baseline_reason,
                expires=args.baseline_expires)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return None, 2
        except OSError as exc:
            print(f"Error: could not write baseline: {exc}", file=sys.stderr)
            return None, 1
        notes.append(f"Baseline written to {args.write_baseline} "
                     f"({count} entries; no secrets stored; expires "
                     f"{args.baseline_expires})")
    elif getattr(args, "check_baseline", None) \
            or getattr(args, "baseline", None):
        path = args.check_baseline or args.baseline
        try:
            entries = load_baseline(path)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return None, 2
        comparison = compare_baseline(findings, entries)
        findings = comparison["new"]
        suppressed = comparison["suppressed_count"]
        if getattr(args, "check_baseline", None):
            baseline_check = {key: comparison[key] for key in
                              ("new_count", "suppressed_count",
                               "stale_count", "baseline_entries",
                               "expired_count", "expired_matched_count",
                               "legacy_count")}
            notes.append(
                f"Baseline check: {baseline_check['new_count']} new, "
                f"{suppressed} known (suppressed), "
                f"{baseline_check['stale_count']} stale baseline "
                "entr" + ("y" if baseline_check["stale_count"] == 1
                          else "ies"))
        report_baseline_state(comparison)
    summary = summarize(findings, target, files_scanned,
                        suppressed=suppressed, notes=notes,
                        baseline_check=baseline_check,
                        baseline_expired=baseline_expired,
                        baseline_legacy=baseline_legacy)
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
    scan.add_argument("--max-files", type=int, default=None,
                      help="max JS files to fetch, source-map "
                           "originals included (default 50)")
    scan.add_argument("--max-bytes", type=int, default=None,
                      help="max bytes per fetched response; larger "
                           "responses are truncated before analysis "
                           f"(default {FETCH_DEFAULT_MAX_BYTES})")
    _add_timeout_arg(scan, FETCH_DEFAULT_TIMEOUT, 120, "request")
    scan.add_argument("--source-maps", action=argparse.BooleanOptionalAction,
                      default=None, dest="source_maps",
                      help="follow same-origin source maps (default); "
                           "--no-source-maps disables")
    _add_report_args(scan)

    local = sub.add_parser(
        "scan-local", aliases=["local"],
        help="scan local files/directories (no network)")
    local.add_argument("paths", nargs="+", metavar="PATH",
                       help="file(s) or directory(ies) to scan; directories "
                            "are walked for JS/TS/JSON/HTML/.map files, "
                            "skipping node_modules/.git/hidden dirs")
    local.add_argument("--max-files", type=int, default=None,
                       help=f"max files to read (default {DEFAULT_MAX_FILES})")
    local.add_argument("--max-bytes", type=int, default=None,
                       help="max bytes per file "
                            f"(default {DEFAULT_MAX_BYTES})")
    local.add_argument("--include-vendored",
                       action=argparse.BooleanOptionalAction,
                       default=None,
                       help="also scan node_modules/.git/hidden "
                            "directories (--no-include-vendored "
                            "overrides a config file)")
    _add_report_args(local)

    history = sub.add_parser(
        "scan-git-history", aliases=["git-history"],
        help="scan added lines in a local git repository's commit "
             "patches (no network)")
    history.add_argument("path", nargs="?", default=".",
                         help="repository directory (default: .)")
    history.add_argument("--max-commits", type=int, default=None,
                         help="max commits to scan, newest first "
                              f"(default {DEFAULT_MAX_COMMITS}, max 5000)")
    history.add_argument("--max-patch-bytes", type=int, default=None,
                         help="max patch bytes per commit; larger "
                              "patches are truncated and reported "
                              f"(default {DEFAULT_MAX_PATCH_BYTES})")
    _add_timeout_arg(history, GIT_DEFAULT_TIMEOUT, 600, "git invocation")
    history.add_argument("--all", action="store_true", dest="all_refs",
                         help="scan all refs, not just HEAD history")
    _add_report_args(history)

    staged = sub.add_parser(
        "scan-staged",
        help="scan staged (index) content of a local git repository; "
             "this is what the pre-commit hook runs")
    staged.add_argument("path", nargs="?", default=".",
                        help="repository directory (default: .)")
    staged.add_argument("--max-files", type=int, default=None,
                        help=f"max staged files to read "
                             f"(default {DEFAULT_MAX_FILES})")
    staged.add_argument("--max-bytes", type=int, default=None,
                        help="max bytes per staged file "
                             f"(default {DEFAULT_MAX_BYTES})")
    _add_timeout_arg(staged, GIT_DEFAULT_TIMEOUT, 600, "git invocation")
    staged.add_argument("--fail-on", choices=list(SEVERITY_ORDER),
                        metavar="SEVERITY",
                        help="exit 1 if any staged finding is at this "
                             "severity or higher")
    _add_entropy_arg(staged)
    _add_config_arg(staged)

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

    # Resolve --config + defaults before doing any work (in
    # particular before fetching anything): CLI flag > config file >
    # built-in default. Options left as None by argparse were not
    # given on the command line.
    canonical = {"local": "scan-local",
                 "git-history": "scan-git-history"}.get(
                     args.command, args.command)
    if canonical in ("scan", "scan-local", "scan-git-history",
                     "scan-staged", "demo"):
        config: dict = {}
        if getattr(args, "config", None):
            try:
                config = load_config(args.config)
                check_config_applies(config, canonical, args.config)
            except ValueError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 2
        for key, value in config.items():
            if getattr(args, key, None) is None:
                setattr(args, key, value)
        defaults = {
            "max_files": 50 if canonical == "scan" else DEFAULT_MAX_FILES,
            "max_bytes": DEFAULT_MAX_BYTES,
            "max_commits": DEFAULT_MAX_COMMITS,
            "max_patch_bytes": DEFAULT_MAX_PATCH_BYTES,
            "include_vendored": False,
            "source_maps": True,
            "timeout": (FETCH_DEFAULT_TIMEOUT if canonical == "scan"
                        else GIT_DEFAULT_TIMEOUT),
        }
        for key, value in defaults.items():
            if hasattr(args, key) and getattr(args, key) is None:
                setattr(args, key, value)
        # Baseline writing is deliberate: reason + expiry are required
        # on the command line (never from config), validated up front.
        if getattr(args, "write_baseline", None):
            if not getattr(args, "baseline_reason", None) \
                    or not getattr(args, "baseline_expires", None):
                print("Error: --write-baseline requires "
                      "--baseline-reason \"why these findings are "
                      "accepted\" and --baseline-expires YYYY-MM-DD "
                      "(entries stop suppressing after that date).",
                      file=sys.stderr)
                return 2
            try:
                args.baseline_reason = validate_reason(
                    args.baseline_reason)
                args.baseline_expires = validate_expiry(
                    args.baseline_expires)
            except ValueError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 2
        elif getattr(args, "baseline_reason", None) \
                or getattr(args, "baseline_expires", None):
            print("Error: --baseline-reason/--baseline-expires only "
                  "apply together with --write-baseline.",
                  file=sys.stderr)
            return 2

    if args.command == "list":
        for pattern in PATTERNS:
            print(f"[{pattern.severity:8}] {pattern.name} - {pattern.description}")
        print("[low-high] Generic High-Entropy String - heuristic detector "
              "(quoted strings, hash/UUID/URL exclusions, contextual "
              "scoring by assigned name, low/medium confidence)")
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
                entropy_threshold=args.entropy_threshold,
                timeout=args.timeout)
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
                entropy_threshold=args.entropy_threshold,
                timeout=args.timeout)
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
    try:
        validate_fetch_limits(args.max_files, args.max_bytes,
                              args.timeout)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    try:
        sources = fetch_js_sources(args.url, max_files=args.max_files,
                                   max_bytes=args.max_bytes,
                                   timeout=args.timeout,
                                   include_source_maps=args.source_maps)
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
