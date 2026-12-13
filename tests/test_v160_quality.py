"""v1.6.0 quality release: confidence tiers, benchmarks, edge cases.

All values are synthetic (assembled from fragments or seeded payloads
from benchmarks/cases.py); no network, no real secrets.
"""
import contextlib
import io
import json
import subprocess
from pathlib import Path

from jshunter.analyzer import (CONFIDENCE_TIERS, analyze_text,
                               confidence_tier, fingerprint)
from jshunter.baseline import compare_baseline, load_baseline, write_baseline
from jshunter.checksums import github_checksum_suffix
from jshunter.cli import main
from jshunter.config import load_config
from jshunter.fetcher import extract_sources_content, validate_fetch_limits
from jshunter.local_scan import collect_local_sources
from jshunter.report import html_report, json_report, sarif_report, summarize

ROOT = Path(__file__).resolve().parent.parent
_F = "FAKE"
_STRONG = "K9mQ2vR7zL4pW8nB3jH6tY1sD5fG0aZx"  # synthetic, invented


def _run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


def _gh(valid=True):
    payload = _F * 7 + "12"
    suffix = github_checksum_suffix(payload)
    if not valid:
        suffix = suffix[:-1] + ("0" if suffix[-1] != "0" else "1")
    return f"ghp_{payload}{suffix}"


# --- unified confidence tier -------------------------------------------

def test_tier_mapping_all_branches():
    cases = [
        ({"confidence": "high", "checksum": "valid"}, "confirmed"),
        ({"confidence": "low", "checksum": "invalid"}, "needs-review"),
        ({"confidence": "high", "jwt_expired": True}, "needs-review"),
        ({"confidence": "low", "context_signal": "innocent-name"},
         "needs-review"),
        ({"confidence": "medium", "context_signal": "secret-name"},
         "likely"),
        ({"confidence": "high", "type": "Stripe Live Secret Key"},
         "confirmed"),
        ({"confidence": "medium", "type": "Cloud Storage Bucket URL"},
         "likely"),
        ({"confidence": "medium", "type": "Generic API Key Assignment"},
         "likely"),
        ({"confidence": "low", "type": "Generic Password Assignment"},
         "needs-review"),
        ({"confidence": "bogus"}, "needs-review"),
        ({}, "needs-review"),
    ]
    for finding, expected in cases:
        tier, reason = confidence_tier(finding)
        assert tier == expected, finding
        assert tier in CONFIDENCE_TIERS and reason


def test_tier_on_every_finding_and_in_all_reports():
    text = (f'const a = "sk_live_{_F * 4}1234";'
            f'const b = "{_gh(valid=False)}";'
            f'const contentHash = "{_STRONG}";'
            'fetch("/api/v1/internal/export");')
    findings = analyze_text(text, source="app.js")
    assert findings
    assert all(f["confidence_tier"] in CONFIDENCE_TIERS for f in findings)
    assert all(f["confidence_reason"] for f in findings)
    # Legacy confidence is unchanged for existing consumers.
    assert all(f["confidence"] in ("high", "medium", "low")
               for f in findings)
    summary = summarize(findings, "local", 1)
    assert sum(summary["by_confidence_tier"].values()) == len(findings)
    document = json.loads(json_report(summary))
    assert document["schema_version"] == 1  # additive fields only
    assert all("confidence_tier" in r and "confidence_reason" in r
               for r in document["results"])
    sarif = json.loads(sarif_report(summary))
    for result in sarif["runs"][0]["results"]:
        assert result["properties"]["confidence_tier"] in CONFIDENCE_TIERS
        assert result["properties"]["confidence_reason"]
    page = html_report(summary)
    for marker in ('id="filter-tier"', 'data-confidence-tier="confirmed"',
                   'data-confidence-tier="needs-review"',
                   "checksum invalid"):
        assert marker in page, marker
    # No report leaks a full synthetic value.
    for blob in (json_report(summary), sarif_report(summary), page):
        assert f"sk_live_{_F * 4}1234" not in blob
        assert _gh(valid=False) not in blob
        assert _STRONG not in blob


def test_tier_does_not_break_baseline_or_fingerprint(tmp_path):
    secret = "sk_live_" + _F * 4 + "1234"
    findings = analyze_text(f'const k = "{secret}";', source="app.js")
    finding = findings[0]
    assert finding["fingerprint"] == fingerprint(
        finding["type"], "app.js", secret)
    path = tmp_path / "baseline.json"
    write_baseline(str(path), findings, reason="synthetic fixture",
                   expires="2026-12-31", today="2026-01-01")
    entries = load_baseline(str(path))
    comparison = compare_baseline(findings, entries, today="2026-06-01")
    assert comparison["suppressed_count"] == 1
    assert comparison["new_count"] == 0
    assert secret not in path.read_text(encoding="utf-8")
    assert "confidence_tier" not in path.read_text(encoding="utf-8")


# --- edge cases: empty / huge / binary ----------------------------------

def test_empty_and_whitespace_inputs(tmp_path):
    assert analyze_text("") == []
    assert analyze_text("   \n\t\n") == []
    empty = tmp_path / "empty.js"
    empty.write_text("", encoding="utf-8")
    code, out, _ = _run_cli(["scan-local", str(empty)])
    assert code == 0 and "No exposed secrets" in out
    code, out, _ = _run_cli(["scan-local", str(tmp_path)])
    assert code == 0


def test_huge_file_skipped_exact_limit_scanned_and_cap(tmp_path):
    big = tmp_path / "big.js"
    big.write_text("x" * 5000, encoding="utf-8")
    result = collect_local_sources([str(tmp_path)], max_bytes=4096)
    assert result.skipped_oversize == 1 and result.files_scanned == 0
    exact = tmp_path / "exact.js"
    exact.write_text("y" * 4096, encoding="utf-8")
    result = collect_local_sources([str(exact)], max_bytes=4096)
    assert result.files_scanned == 1
    for index in range(5):
        (tmp_path / f"f{index}.js").write_text("const a = 1;",
                                               encoding="utf-8")
    result = collect_local_sources([str(tmp_path)], max_files=3,
                                   max_bytes=100_000)
    assert result.truncated and result.files_scanned <= 3


def test_analyze_very_long_line_and_many_strings():
    filler = "const a = 1;" * 40_000  # ~520k chars, one line
    text = filler + f'const k = "sk_live_{_F * 4}1234";'
    findings = analyze_text(text, source="bundle.js")
    assert any(f["type"] == "Stripe Live Secret Key" for f in findings)
    many = "\n".join(f'const v{i} = "value-{i}-abcdefghij";'
                     for i in range(5000))
    assert isinstance(analyze_text(many, source="many.js"), list)


def test_binary_files_skipped_and_control_chars_survived(tmp_path):
    binary = tmp_path / "blob.js"
    binary.write_bytes(b"\x00\x01\x02" + b"A" * 100)
    result = collect_local_sources([str(binary)])
    assert result.skipped_binary == 1 and result.sources == []
    findings = analyze_text(
        'const s = "\x00\x07\x1b"; const k = "sk_live_'
        + _F * 4 + '1234";', source="ctrl.js")
    assert any(f["type"] == "Stripe Live Secret Key" for f in findings)
    # Unicode / RTL text around a finding does not break analysis.
    findings = analyze_text(
        'const label = "سر تجريبي 🔑"; const k = "AKIA'
        + _F * 3 + '1234";', source="uni.js")
    assert any(f["type"] == "AWS Access Key ID" for f in findings)


# --- edge cases: source maps --------------------------------------------

def test_corrupt_source_maps_never_crash(tmp_path):
    for text in ("", "not json", "[]", "42", '{"sourcesContent": "x"}',
                 '{"sourcesContent": [42, null, ""]}',
                 '{"sources": "x", "sourcesContent": ["const a=1;"]}'):
        assert isinstance(extract_sources_content(text, "m.map"), list)
    mixed = extract_sources_content(
        json.dumps({"sources": ["a.ts", 7],
                    "sourcesContent": [None, "const b = 2;"]}), "m.map")
    assert len(mixed) == 1 and "const b" in mixed[0][1]
    bad_map = tmp_path / "app.js.map"
    bad_map.write_text("{corrupt", encoding="utf-8")
    code, _, _ = _run_cli(["scan-local", str(tmp_path)])
    assert code == 0


# --- edge cases: baseline / config validation ---------------------------

def test_invalid_baselines_rejected(tmp_path):
    variants = [
        "",
        "{truncated",
        '{"version": 2, "entries": {}}',
        '{"version": true, "entries": []}',
        '{"version": 2, "entries": [{"fingerprint": "ABCDEF0123456789",'
        ' "type": "T", "source": "a.js", "reason": "r",'
        ' "expires": "2099-01-01"}]}',  # uppercase fingerprint
        '{"version": 2, "entries": [{"fingerprint": "abcdef0123456789",'
        ' "type": "T", "source": "a.js", "reason": "r",'
        ' "expires": "2099-02-30"}]}',  # not a real date
        '{"version": 2, "entries": [{"fingerprint": "abcdef0123456789",'
        ' "type": "T", "source": "a.js", "reason": "   ",'
        ' "expires": "2099-01-01"}]}',  # blank reason
    ]
    for index, content in enumerate(variants):
        path = tmp_path / f"bad{index}.json"
        path.write_text(content, encoding="utf-8")
        try:
            load_baseline(str(path))
        except ValueError:
            continue
        raise AssertionError(f"variant {index} was accepted")
    # Oversize baseline and directory-as-baseline are clean errors.
    huge = tmp_path / "huge.json"
    huge.write_bytes(b" " * 10_000_001)
    for path in (huge, tmp_path):
        try:
            load_baseline(str(path))
        except ValueError:
            pass
        else:
            raise AssertionError(f"{path} was accepted")


def test_invalid_configs_rejected(tmp_path):
    variants = [
        "",
        "[jshunter]\ntimeout = \"soon\"\n",
        "[jshunter]\ntimeout = 0\n",
        "[jshunter]\ntimeout = 601\n",
        "[jshunter]\ntimeout = true\n",
        "[jshunter]\nmax_files = 1\nmax_files = 2\n",  # duplicate key
        "[jshunter]\nunknown_key = 1\n",
    ]
    for index, content in enumerate(variants):
        path = tmp_path / f"cfg{index}.toml"
        path.write_text(content, encoding="utf-8")
        try:
            load_config(str(path))
        except ValueError:
            continue
        raise AssertionError(f"variant {index} was accepted")
    try:
        load_config(str(tmp_path))  # directory
    except ValueError:
        pass
    else:
        raise AssertionError("directory config was accepted")
    # timeout / max_bytes now apply to scan; timeout does not apply
    # to demo (inapplicable keys are errors, never ignored).
    cfg = tmp_path / "scan.toml"
    cfg.write_text("[jshunter]\ntimeout = 5\nmax_bytes = 1000\n",
                   encoding="utf-8")
    assert load_config(str(cfg)) == {"timeout": 5.0, "max_bytes": 1000}
    code, _, err = _run_cli(["demo", "--config", str(cfg)])
    assert code == 2 and "does not apply" in err


# --- resource limits -----------------------------------------------------

def test_resource_limit_validation():
    for args in ((0, 100, 5), (100_001, 100, 5), (10, 0, 5),
                 (10, 100_000_001, 5), (10, 100, 0), (10, 100, 121),
                 (10, 100, -1)):
        try:
            validate_fetch_limits(*args)
        except ValueError:
            continue
        raise AssertionError(f"{args} was accepted")
    validate_fetch_limits(50, 2_000_000, 15)  # defaults are valid
    # CLI rejects bad limits before any fetch (unreachable URL would
    # exit 1 if validation regressed and a fetch was attempted).
    for extra in (["--timeout", "0"], ["--timeout", "121"],
                  ["--max-bytes", "0"], ["--max-files", "100001"]):
        code, _, _ = _run_cli(
            ["scan", "https://127.0.0.1:9/x.js", "--i-am-authorized"]
            + extra)
        assert code == 2, extra
    # Config timeout above the fetch ceiling is rejected for scan.
    code, _, _ = _run_cli(["scan-local", ".", "--max-files", "0"])
    assert code == 2
    code, _, _ = _run_cli(["scan-local", ".", "--max-bytes", "100000001"])
    assert code == 2


def test_staged_oversize_blob_skipped(tmp_path):
    def git(*args):
        subprocess.run(["git", "-C", str(tmp_path), *args], check=True,
                       capture_output=True)
    git("init", "-q")
    git("config", "user.email", "bench@example.invalid")
    git("config", "user.name", "Benchmark")
    (tmp_path / "big.js").write_bytes(b"x" * 3_000_000)
    git("add", "big.js")
    from jshunter.git_scan import scan_staged
    result = scan_staged(str(tmp_path), max_bytes=1024)
    assert result.skipped_oversize == 1
    assert result.findings == []


# --- benchmark false-positive guards -------------------------------------

def test_benchmark_false_positive_guards():
    innocent = [
        'const id = "123e4567-e89b-12d3-a456-426614174000";',  # UUID
        f'const etag = "{_STRONG}";',  # integrity context
        f'const k = "pk_live_{_STRONG[:24]}";',  # publishable key
        f'const c = {{api_key: "pk_test_{_STRONG[:24]}"}};',
    ]
    for text in innocent:
        assert analyze_text(text, source="t.js") == [], text
    # Downgraded, not suppressed: innocent name and bad checksum are
    # needs-review, never confirmed/likely.
    for text in (f'const contentHash = "{_STRONG}";',
                 f'const k = "{_gh(valid=False)}";'):
        findings = analyze_text(text, source="t.js")
        assert findings
        assert all(f["confidence_tier"] == "needs-review"
                   for f in findings)
    # Known limitation, measured in BENCHMARKS.md: a vendor-shaped
    # placeholder is still confirmed (format only).
    findings = analyze_text(f'const k = "sk_live_{_F * 4}1234";',
                            source="t.js")
    assert findings[0]["confidence_tier"] == "confirmed"


def test_benchmark_metrics_consistent_and_documented():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "run_benchmarks", ROOT / "benchmarks" / "run_benchmarks.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    report = module.evaluate()
    overall = report["overall"]
    assert overall["tp"] + overall["fn"] == sum(
        1 for r in report["results"] if r["expected"])
    assert overall["fp"] + overall["tn"] == sum(
        1 for r in report["results"] if not r["expected"])
    assert report["cases"] >= 60
    # BENCHMARKS.md carries the same real numbers.
    doc = (ROOT / "BENCHMARKS.md").read_text(encoding="utf-8")
    marker = (f"TP={overall['tp']} FP={overall['fp']} "
              f"FN={overall['fn']} TN={overall['tn']}")
    assert marker in doc
    # The report never embeds case text / synthetic values.
    blob = json.dumps(report)
    assert "sk_live_" not in blob and _STRONG not in blob
