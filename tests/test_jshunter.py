from jshunter.analyzer import analyze_text, redact, score, shannon_entropy
from jshunter.cli import SAMPLE_JS
from jshunter.patterns import PATTERNS


def types(text):
    return {f["type"] for f in analyze_text(text, source="t.js")}


def test_pattern_library_size():
    assert len(PATTERNS) >= 25


def test_detects_aws_and_stripe():
    found = types('const a="AKIAFAKEFAKEFAKE1234";const b="sk_live_FAKEFAKEFAKE1234";')
    assert "AWS Access Key ID" in found
    assert "Stripe Live Secret Key" in found


def test_detects_jwt_and_webhook():
    text = ('const j="eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.FAKEsignature";'
            'const w="https://discord.com/api/webhooks/123456789/FAKE-FAKE_123";')
    found = types(text)
    assert "JSON Web Token" in found
    assert "Discord Webhook URL" in found


def test_redaction_never_leaks_full_secret():
    secret = "ghp_FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE1234"
    findings = analyze_text(f'const t="{secret}";', source="t.js")
    assert findings and all(secret not in f["redacted"] for f in findings)
    assert redact(secret).startswith("ghp_FA")


def test_generic_low_entropy_and_placeholders_filtered():
    text = 'const c={api_key:"aaaaaaaaaaaa", secret_key:"your-secret-here-please"};'
    assert "Generic API Key Assignment" not in types(text)
    assert "Generic Secret Assignment" not in types(text)


def test_generic_high_entropy_detected():
    assert "Generic API Key Assignment" in types(
        'const c={api_key:"kX9$mQ2!vR7#zL4&pW8"};')


def test_internal_endpoint_and_bucket():
    text = ('fetch("/api/v2/internal/export");'
            'const b="https://demo.s3.eu-west-1.amazonaws.com/x.js";')
    found = types(text)
    assert "Internal API Endpoint" in found
    assert "Cloud Storage Bucket URL" in found


def test_entropy_and_score():
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("abcd") == 2.0
    value, grade = score([])
    assert (value, grade) == (100, "A")
    value, grade = score([{"severity": "critical"}] * 4)
    assert value == 0 and grade == "F"


def test_demo_sample_findings():
    findings = analyze_text(SAMPLE_JS, source="demo.js")
    assert len(findings) >= 8
    assert all("FAKEFAKEFAKEFAKE" not in f["redacted"] for f in findings)


def test_sort_findings_by_real_severity_order():
    from jshunter.cli import sort_findings
    findings = [{"severity": s, "type": "x", "line": 1}
                for s in ("info", "low", "critical", "medium", "high")]
    assert [f["severity"] for f in sort_findings(findings)] == [
        "critical", "high", "medium", "low", "info"]


def test_cross_origin_redirect_not_processed():
    import jshunter.fetcher as fetcher
    original = fetcher._fetch_with_final_url
    fetcher._fetch_with_final_url = lambda url, max_bytes, timeout: (
        "const x = 1;", "https://other.example/app.js")
    try:
        assert fetcher.fetch_js_sources("https://target.example/app.js") == []
    finally:
        fetcher._fetch_with_final_url = original


# --- v1.2.0 -------------------------------------------------------------

def _jwt(exp):
    import base64
    import json as _json
    def enc(obj):
        return base64.urlsafe_b64encode(
            _json.dumps(obj, separators=(",", ":")).encode()
        ).decode().rstrip("=")
    return enc({"alg": "HS256"}) + "." + enc({"sub": "fake", "exp": exp}) \
        + ".FAKEsignatureFAKE"


def test_new_vendor_patterns():
    text = (
        'const a="github_pat_' + "A1" * 11 + "_" + "b2" * 29 + 'x";'
        'const b="rk_live_' + "FAKE" * 4 + '1234";'
        'const c="rk_test_' + "FAKE" * 4 + '1234";'
        'const d="GOCSPX-' + "FAKE" * 7 + '";')
    found = {f["type"]: f for f in analyze_text(text, source="t.js")}
    assert found["GitHub Fine-Grained Token"]["confidence"] == "high"
    assert found["Stripe Restricted Key"]["severity"] == "high"
    assert found["Stripe Restricted Test Key"]["severity"] == "medium"
    assert found["Google OAuth Client Secret"]["severity"] == "critical"
    assert all("FAKEFAKE" not in f["redacted"] for f in found.values())


def test_jwt_expiry_decoded_and_redacted():
    expired = _jwt(1700000000)   # 2023-11-14
    live = _jwt(4102444700)      # 2099, still < sanity bound
    f_exp = [f for f in analyze_text(f'const j="{expired}";', now=1800000000)
             if f["type"] == "JSON Web Token"][0]
    assert f_exp["jwt_expired"] is True
    assert f_exp["jwt_expires_at"] == "2023-11-14T22:13:20Z"
    assert f_exp["severity"] == "low" and expired not in str(f_exp)
    f_live = [f for f in analyze_text(f'const j="{live}";', now=1800000000)
              if f["type"] == "JSON Web Token"][0]
    assert f_live["jwt_expired"] is False and f_live["severity"] == "high"
    assert live not in str(f_live)


def test_entropy_detector_positive_and_confidence():
    text = 'const sessionToken = "xK9mQ2vR7zL4pW8nB3jH6tY1sD5fG0aZ";'
    found = [f for f in analyze_text(text)
             if f["type"] == "Generic High-Entropy String"]
    assert len(found) == 1
    assert found[0]["confidence"] in ("low", "medium")
    assert "xK9mQ2vR7zL4pW8nB3jH6tY1sD5fG0aZ" not in str(found[0])


def test_entropy_detector_false_positive_exclusions():
    text = (
        # sha256 hex hash, UUID, URL, data URI, SRI hash, domain, filename
        'const h="9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";'
        'const u="123e4567-e89b-12d3-a456-426614174000";'
        'const url="https://cdn.example-assets.com/lib/v2/bundle.min.js";'
        'const d="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAAB";'
        'const s="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC";'
        'const integrity="oQVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC";'
        'const camel="someVeryLongCamelCaseIdentifierName";')
    assert "Generic High-Entropy String" not in types(text)


def test_dedup_same_value_and_cross_pattern():
    secret = "sk-ant-" + "FAKE" * 6 + "1234"
    text = f'const a="{secret}";const b="{secret}";'
    findings = analyze_text(text)
    # Anthropic shape also matches the OpenAI pattern: report once, x2.
    assert len(findings) == 1
    assert findings[0]["type"] == "Anthropic API Key"
    assert findings[0]["occurrences"] == 2
    from jshunter.analyzer import dedupe_findings
    merged = dedupe_findings(findings + findings)
    assert len(merged) == 1 and merged[0]["occurrences"] == 4


def test_confidence_present_on_all_findings():
    findings = analyze_text(SAMPLE_JS, source="demo.js")
    assert findings and all(
        f["confidence"] in ("high", "medium", "low") for f in findings)


def _fake_fetch(routes):
    def fetch(url, max_bytes, timeout):
        text, final = routes[url]
        return text, final
    return fetch


def test_source_map_same_origin_sources_content():
    import json as _json
    import jshunter.fetcher as fetcher
    secret = "ghp_" + "FAKE" * 8 + "1234"
    source_map = _json.dumps({
        "version": 3, "sources": ["../src/config.ts"],
        "sourcesContent": [f'export const token = "{secret}";'],
        "mappings": "AAAA"})
    routes = {
        "https://target.example/app.js": (
            "console.log(1);\n//# sourceMappingURL=app.js.map",
            "https://target.example/app.js"),
        "https://target.example/app.js.map": (
            source_map, "https://target.example/app.js.map"),
    }
    original = fetcher._fetch_with_final_url
    fetcher._fetch_with_final_url = _fake_fetch(routes)
    try:
        sources = fetcher.fetch_js_sources("https://target.example/app.js")
    finally:
        fetcher._fetch_with_final_url = original
    labels = [label for label, _ in sources]
    assert any(label.endswith("#../src/config.ts") for label in labels)
    findings = [f for label, text in sources
                for f in analyze_text(text, source=label)]
    assert any(f["type"] == "GitHub Personal Access Token"
               and "config.ts" in f["source"] for f in findings)
    assert all(secret not in f["redacted"] for f in findings)


def test_source_map_cross_origin_and_redirect_skipped():
    import json as _json
    import jshunter.fetcher as fetcher
    source_map = _json.dumps({"sources": ["x.ts"],
                               "sourcesContent": ["const a=1;"]})
    for js, routes in (
        # map hosted cross-origin: never fetched
        ("//# sourceMappingURL=https://other.example/app.js.map",
         {"https://target.example/app.js": (
             "x();\n//# sourceMappingURL=https://other.example/app.js.map",
             "https://target.example/app.js")}),
        # same-origin map URL that redirects off-origin: discarded
        ("//# sourceMappingURL=app.js.map",
         {"https://target.example/app.js": (
              "x();\n//# sourceMappingURL=app.js.map",
              "https://target.example/app.js"),
          "https://target.example/app.js.map": (
              source_map, "https://other.example/app.js.map")}),
    ):
        original = fetcher._fetch_with_final_url
        fetcher._fetch_with_final_url = _fake_fetch(routes)
        try:
            sources = fetcher.fetch_js_sources(
                "https://target.example/app.js")
        finally:
            fetcher._fetch_with_final_url = original
        assert [label for label, _ in sources] == [
            "https://target.example/app.js"], js


def test_source_map_inline_data_uri_and_no_sources_content():
    import base64
    import json as _json
    import jshunter.fetcher as fetcher
    payload = base64.b64encode(_json.dumps({
        "sources": ["a.ts"], "sourcesContent": ["const a = 1;"]}
    ).encode()).decode()
    js = f"x();\n//# sourceMappingURL=data:application/json;base64,{payload}"
    routes = {"https://target.example/app.js": (
        js, "https://target.example/app.js")}
    original = fetcher._fetch_with_final_url
    fetcher._fetch_with_final_url = _fake_fetch(routes)
    try:
        sources = fetcher.fetch_js_sources("https://target.example/app.js")
        off = fetcher.fetch_js_sources("https://target.example/app.js",
                                       include_source_maps=False)
    finally:
        fetcher._fetch_with_final_url = original
    assert len(sources) == 2 and sources[1][1] == "const a = 1;"
    assert len(off) == 1
    # A map without sourcesContent contributes nothing.
    assert fetcher.extract_sources_content(
        '{"sources":["a.ts"],"mappings":"AAAA"}', "m.map") == []


# --- v1.3.0 -------------------------------------------------------------

def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _future_date(days=90):
    from datetime import datetime, timedelta, timezone
    return (datetime.now(timezone.utc).date()
            + timedelta(days=days)).isoformat()


_BASELINE_REASON = "accepted fake fixture for tests"


def _write_baseline_args(path):
    return ["--write-baseline", str(path),
            "--baseline-reason", _BASELINE_REASON,
            "--baseline-expires", _future_date()]


def test_version_is_1_5_0():
    import jshunter
    assert jshunter.__version__ == "1.5.0"


def test_local_scan_tree_relative_paths_and_pruning(tmp_path):
    from jshunter.local_scan import collect_local_sources
    secret = "AKIA" + "FAKE" * 3 + "1234"
    _write(tmp_path / "src" / "app.js", f'const a="{secret}";')
    _write(tmp_path / "config.json", '{"api_key": "kX9$mQ2!vR7#zL4&pW8"}')
    _write(tmp_path / "index.html", "<script>fetch('/api/v1/users')</script>")
    _write(tmp_path / "node_modules" / "pkg" / "x.js",
           'const b="sk_live_' + "FAKE" * 4 + '1234";')
    _write(tmp_path / ".git" / "hooks" / "y.js",
           'const c="sk_live_' + "FAKE" * 4 + '1234";')
    _write(tmp_path / "notes.md", f'const d="{secret}";')  # extension skipped
    result = collect_local_sources([str(tmp_path)])
    labels = {label for label, _ in result.sources}
    assert labels == {"src/app.js", "config.json", "index.html"}
    assert result.files_scanned == 3 and result.pruned_dirs == 2
    findings = [f for label, text in result.sources
                for f in analyze_text(text, source=label)]
    assert {f["source"] for f in findings} <= labels
    assert "AWS Access Key ID" in {f["type"] for f in findings}
    assert "Stripe Live Secret Key" not in {f["type"] for f in findings}
    # Opting in scans the vendored tree too.
    vendored = collect_local_sources([str(tmp_path)], include_vendored=True)
    assert "node_modules/pkg/x.js" in {label for label, _ in vendored.sources}


def test_local_scan_limits_binary_and_explicit_file(tmp_path):
    from jshunter.local_scan import collect_local_sources
    _write(tmp_path / "a.js", "const a = 1;")
    _write(tmp_path / "b.js", "const b = 2;")
    _write(tmp_path / "big.js", "x" * 5000)
    (tmp_path / "bin.js").write_bytes(b"\x00\x01\x02binary")
    result = collect_local_sources([str(tmp_path)], max_bytes=1000)
    assert {label for label, _ in result.sources} == {"a.js", "b.js"}
    assert result.skipped_oversize == 1 and result.skipped_binary == 1
    capped = collect_local_sources([str(tmp_path)], max_files=1,
                                   max_bytes=1000)
    assert capped.files_scanned == 1 and capped.truncated is True
    # An explicitly named file is scanned whatever its extension.
    odd = _write(tmp_path / "creds.txt", 'const a="AKIA' + "FAKE" * 3 + '1234";')
    explicit = collect_local_sources([str(odd)])
    assert explicit.files_scanned == 1
    assert explicit.sources[0][0] == "creds.txt"  # no absolute path leaked
    try:
        collect_local_sources([str(tmp_path / "missing")])
        raise AssertionError("missing path must raise")
    except ValueError:
        pass


def test_local_scan_source_map_and_symlink_not_followed(tmp_path):
    import json as _json
    import os
    from jshunter.local_scan import collect_local_sources
    secret = "ghp_" + "FAKE" * 8 + "1234"
    _write(tmp_path / "app.js.map", _json.dumps({
        "version": 3, "sources": ["src/config.ts"],
        "sourcesContent": [f'export const t = "{secret}";'],
        "mappings": "AAAA"}))
    outside = tmp_path.parent / (tmp_path.name + "-outside")
    _write(outside / "evil.js", 'const e="sk_live_' + "FAKE" * 4 + '1234";')
    try:
        os.symlink(outside, tmp_path / "linked")
    except OSError:
        pass  # platform without symlinks: map assertions still run
    result = collect_local_sources([str(tmp_path)])
    labels = [label for label, _ in result.sources]
    assert labels == ["app.js.map#src/config.ts"]
    assert result.skipped_symlink >= 1 or not (tmp_path / "linked").exists()


def _mint_github_token(prefix="ghp_", payload="FAKE" * 7 + "12"):
    from jshunter.checksums import github_checksum_suffix
    return prefix + payload + github_checksum_suffix(payload)


def test_github_checksum_valid_invalid_and_not_applicable():
    from jshunter.checksums import verify_github_token
    valid = _mint_github_token()
    assert len(valid) == 40 and verify_github_token(valid) is True
    # Flip the last checksum character: must stop verifying.
    flipped = valid[:-1] + ("0" if valid[-1] != "0" else "1")
    assert verify_github_token(flipped) is False
    assert verify_github_token("ghp_" + "FAKE" * 9) is False
    assert verify_github_token(_mint_github_token("ghs_")) is True
    # Not applicable: other formats / lengths are not guessed at.
    assert verify_github_token("github_pat_" + "A1" * 30) is None
    assert verify_github_token("npm_" + "A1" * 18) is None
    assert verify_github_token("ghp_" + "A1" * 25) is None  # body too long


def test_checksum_adjusts_confidence_and_never_leaks():
    valid = _mint_github_token()
    invalid = "ghp_" + "FAKE" * 9
    f_valid = analyze_text(f'const t="{valid}";')[0]
    assert f_valid["checksum"] == "valid"
    assert f_valid["confidence"] == "high" and valid not in str(f_valid)
    f_invalid = analyze_text(f'const t="{invalid}";')[0]
    assert f_invalid["checksum"] == "invalid"
    assert f_invalid["confidence"] == "low"  # kept, but downgraded
    assert f_invalid["severity"] == "critical"
    assert invalid not in str(f_invalid)
    # New ghu_/ghs_/ghr_ pattern, checksum-verified the same way.
    app = _mint_github_token("ghu_")
    f_app = analyze_text(f'const t="{app}";')[0]
    assert f_app["type"] == "GitHub App Token"
    assert f_app["checksum"] == "valid" and app not in str(f_app)


def test_baseline_roundtrip_suppression_and_no_secret(tmp_path):
    from jshunter.baseline import (apply_baseline, load_baseline,
                                   write_baseline)
    secret = "AKIA" + "FAKE" * 3 + "1234"
    findings = analyze_text(f'const a="{secret}";', source="src/app.js")
    assert findings and secret not in str(findings)
    path = tmp_path / "baseline.json"
    assert write_baseline(str(path), findings,
                          reason=_BASELINE_REASON,
                          expires=_future_date()) == 1
    text = path.read_text(encoding="utf-8")
    assert secret not in text and "AKIAFA" not in text  # not even redacted
    entries = load_baseline(str(path))
    kept, suppressed = apply_baseline(findings, entries)
    assert kept == [] and suppressed == 1
    # Same value in another file is a different location: not suppressed.
    elsewhere = analyze_text(f'const a="{secret}";', source="src/other.js")
    kept, suppressed = apply_baseline(elsewhere, entries)
    assert len(kept) == 1 and suppressed == 0
    # Line shifts do not resurrect a baselined finding.
    shifted = analyze_text(f'\n\n\nconst a="{secret}";', source="src/app.js")
    kept, suppressed = apply_baseline(shifted, entries)
    assert kept == [] and suppressed == 1


def test_baseline_rejects_malformed_files(tmp_path):
    from jshunter.baseline import load_baseline
    for content in ("not json", '{"version": 99, "entries": []}',
                    '{"version": 1, "entries": [{"fingerprint": 3}]}'):
        path = _write(tmp_path / "bad.json", content)
        try:
            load_baseline(str(path))
            raise AssertionError("malformed baseline must raise")
        except ValueError:
            pass
    try:
        load_baseline(str(tmp_path / "missing.json"))
        raise AssertionError("missing baseline must raise")
    except ValueError:
        pass


def _run_cli(argv):
    import contextlib
    import io
    from jshunter.cli import main
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


def test_cli_local_baseline_and_fail_on_flow(tmp_path):
    secret = "AKIA" + "FAKE" * 3 + "1234"
    root = tmp_path / "proj"
    _write(root / "src" / "app.js", f'const a="{secret}";')
    baseline = tmp_path / "baseline.json"
    # First run: --fail-on critical trips (exit 1), relative path shown.
    code, out, _ = _run_cli(["scan-local", str(root),
                             "--fail-on", "critical"])
    assert code == 1 and "src/app.js" in out and secret not in out
    # Writing a baseline reports findings but does not trip --fail-on.
    code, out, _ = _run_cli(["scan-local", str(root)]
                            + _write_baseline_args(baseline)
                            + ["--fail-on", "critical"])
    assert code == 0 and baseline.exists() and secret not in \
        baseline.read_text(encoding="utf-8")
    # Later run: suppressed, so --fail-on passes.
    code, out, _ = _run_cli(["scan-local", str(root),
                             "--baseline", str(baseline),
                             "--fail-on", "critical"])
    assert code == 0 and "Suppressed 1" in out
    # A new secret elsewhere is not covered by the baseline.
    _write(root / "src" / "new.js",
           'const b="sk_live_' + "FAKE" * 4 + '1234";')
    code, out, _ = _run_cli(["scan-local", str(root),
                             "--baseline", str(baseline),
                             "--fail-on", "critical"])
    assert code == 1 and "Stripe Live Secret Key" in out
    # Combining both baseline flags is a usage error.
    code, _, _ = _run_cli(["scan-local", str(root),
                           "--baseline", str(baseline)]
                          + _write_baseline_args(baseline))
    assert code == 2


def test_fail_on_thresholds():
    from jshunter.analyzer import findings_at_or_above
    findings = [{"severity": s}
                for s in ("critical", "high", "medium", "low", "info")]
    assert len(findings_at_or_above(findings, "critical")) == 1
    assert len(findings_at_or_above(findings, "medium")) == 3
    assert len(findings_at_or_above(findings, "info")) == 5
    # Demo has critical findings; a clean local dir passes any threshold.
    code, _, _ = _run_cli(["demo", "--fail-on", "critical"])
    assert code == 1
    code, _, _ = _run_cli(["demo"])
    assert code == 0


def test_sarif_structure_levels_and_no_secret(tmp_path):
    import json as _json
    from jshunter.report import sarif_report, summarize
    secret = "AKIA" + "FAKE" * 3 + "1234"
    findings = analyze_text(
        f'const a="{secret}";fetch("/api/v1/users");', source="src/app.js")
    document = _json.loads(sarif_report(summarize(findings, "local", 1)))
    assert document["version"] == "2.1.0"
    run = document["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "JS Secret Hunter"
    assert driver["version"] == "1.5.0"
    rule_ids = {rule["id"] for rule in driver["rules"]}
    assert len(rule_ids) == len(PATTERNS) + 1
    assert run["results"], "expected SARIF results"
    for result in run["results"]:
        assert result["ruleId"] in rule_ids
        assert result["level"] in ("error", "warning", "note")
        location = result["locations"][0]["physicalLocation"]
        assert location["artifactLocation"]["uri"] == "src/app.js"
        assert location["region"]["startLine"] >= 1
        assert "snippet" not in location["region"]
        assert result["partialFingerprints"]["jshunterFingerprint/v1"]
    levels = {r["ruleId"]: r["level"] for r in run["results"]}
    assert levels["aws-access-key-id"] == "error"
    assert levels["internal-api-endpoint"] == "note"
    assert secret not in _json.dumps(document)
    # And through the CLI flag.
    _write(tmp_path / "app.js", f'const a="{secret}";')
    sarif_path = tmp_path / "out.sarif"
    code, _, _ = _run_cli(["scan-local", str(tmp_path),
                           "--sarif", str(sarif_path)])
    assert code == 0
    assert secret not in sarif_path.read_text(encoding="utf-8")


# --- v1.4.0 -------------------------------------------------------------

def _git(repo, *args):
    import subprocess
    proc = subprocess.run(["git", "-C", str(repo), *args],
                          capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    return proc.stdout.strip()


def _make_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test")
    return repo


def _commit(repo, message):
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", message)
    return _git(repo, "rev-parse", "--short", "HEAD")


def test_git_history_finds_added_secret_with_commit_and_path(tmp_path):
    from jshunter.git_scan import scan_git_history
    repo = _make_repo(tmp_path)
    secret = "AKIA" + "FAKE" * 3 + "1234"
    _write(repo / "src" / "app.js", "const a = 1;\n")
    _commit(repo, "clean")
    _write(repo / "src" / "app.js",
           f'const a = 1;\nconst k = "{secret}";\n')
    introducing = _commit(repo, "add fake key")
    # Removing it later does not erase it from history.
    _write(repo / "src" / "app.js", "const a = 1;\n")
    _commit(repo, "remove fake key")
    result = scan_git_history(str(repo))
    assert result.commits_scanned == 3
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding["type"] == "AWS Access Key ID"
    assert finding["source"] == "src/app.js"
    assert finding["line"] == 2
    assert finding["commit"] == introducing
    assert secret not in str(result.findings)
    assert secret not in " ".join(result.notes())
    # CLI: redacted, path + short commit shown, --fail-on trips.
    code, out, _ = _run_cli(["scan-git-history", str(repo),
                             "--fail-on", "critical"])
    assert code == 1 and "src/app.js:2" in out
    assert f"commit {introducing}" in out and secret not in out
    # Baseline written from history suppresses the same finding later.
    baseline = tmp_path / "history-baseline.json"
    code, _, _ = _run_cli(["scan-git-history", str(repo)]
                          + _write_baseline_args(baseline))
    assert code == 0 and secret not in baseline.read_text(encoding="utf-8")
    code, out, _ = _run_cli(["scan-git-history", str(repo),
                             "--check-baseline", str(baseline)])
    assert code == 0 and "0 new" in out


def test_git_history_bounds_and_errors(tmp_path):
    from jshunter.git_scan import scan_git_history
    repo = _make_repo(tmp_path)
    secret = "sk_live_" + "FAKE" * 4 + "1234"
    _write(repo / "a.js", f'const s = "{secret}";\n')
    _commit(repo, "fake secret")
    _write(repo / "a.js", "const s = 1;\n")
    _commit(repo, "clean")
    # max-commits=1 sees only the newest (clean) commit.
    result = scan_git_history(str(repo), max_commits=1)
    assert result.commits_scanned == 1 and result.findings == []
    # A tiny per-commit patch cap truncates and is reported, not hidden.
    result = scan_git_history(str(repo), max_patch_bytes=1024)
    assert result.truncated_commits >= 0  # small patches may fit
    for kwargs in ({"max_commits": 0}, {"max_commits": 99999},
                   {"max_patch_bytes": 10},
                   {"max_patch_bytes": 999_999_999}):
        try:
            scan_git_history(str(repo), **kwargs)
            raise AssertionError(f"bounds must be enforced: {kwargs}")
        except ValueError:
            pass
    # Not a repository / empty repository: clean usage errors.
    code, _, err = _run_cli(["scan-git-history", str(tmp_path)])
    assert code == 2 and secret not in err
    empty_parent = tmp_path / "empty-parent"
    empty_parent.mkdir()
    empty = _make_repo(empty_parent)
    code, _, _ = _run_cli(["scan-git-history", str(empty)])
    assert code == 2


def test_git_history_patch_truncation_reported(tmp_path):
    from jshunter.git_scan import scan_git_history
    repo = _make_repo(tmp_path)
    filler = "".join(f"const x{i} = {i};\n" for i in range(400))
    _write(repo / "big.js", filler)
    _commit(repo, "big file")
    result = scan_git_history(str(repo), max_patch_bytes=1024)
    assert result.truncated_commits == 1
    assert any("truncated" in note for note in result.notes())


def test_scan_staged_reads_index_not_working_tree(tmp_path):
    repo = _make_repo(tmp_path)
    secret = "sk_live_" + "FAKE" * 4 + "1234"
    _write(repo / "app.js", "const a = 1;\n")
    _commit(repo, "clean")
    # Stage a fake secret, then clean the working tree copy: the
    # staged blob is what would be committed, so it must still trip.
    _write(repo / "app.js", f'const s = "{secret}";\n')
    _git(repo, "add", "app.js")
    _write(repo / "app.js", "const a = 1;\n")
    code, out, _ = _run_cli(["scan-staged", str(repo),
                             "--fail-on", "high"])
    assert code == 1 and "Stripe Live Secret Key" in out
    assert "app.js" in out and secret not in out
    # Stage the clean version: passes.
    _git(repo, "add", "app.js")
    code, out, _ = _run_cli(["scan-staged", str(repo),
                             "--fail-on", "high"])
    assert code == 0 and "No exposed secrets" in out
    # Not a repository is a usage error.
    code, _, _ = _run_cli(["scan-staged", str(tmp_path)])
    assert code == 2


def test_install_hook_refuses_overwrite_without_force(tmp_path):
    import os
    import stat
    import jshunter.git_scan as git_scan
    # Point the installer at a scratch hooks dir: this exercises the
    # write/refuse/force logic without depending on the host git
    # configuration (some environments relocate .git/hooks).
    target = tmp_path / "hooks" / "pre-commit"
    original = git_scan.hook_path
    git_scan.hook_path = lambda path=".": target
    try:
        written = git_scan.install_hook(str(tmp_path), fail_on="critical")
        assert written == target and target.exists()
        assert os.access(target, os.X_OK)
        assert stat.S_IMODE(target.stat().st_mode) & 0o111
        body = target.read_text(encoding="utf-8")
        assert "scan-staged --fail-on critical" in body
        assert "install-hook" in body
        # Existing hook: refused without force, content untouched.
        try:
            git_scan.install_hook(str(tmp_path))
            raise AssertionError("overwrite without force must refuse")
        except ValueError:
            pass
        assert target.read_text(encoding="utf-8") == body
        # A foreign hook is protected the same way.
        target.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        try:
            git_scan.install_hook(str(tmp_path))
            raise AssertionError("foreign hook must not be overwritten")
        except ValueError:
            pass
        assert "exit 0" in target.read_text(encoding="utf-8")
        # Explicit force replaces it.
        git_scan.install_hook(str(tmp_path), force=True)
        assert "scan-staged" in target.read_text(encoding="utf-8")
        # CLI surfaces the refusal as exit 2.
        code, _, err = _run_cli(["install-hook", str(tmp_path)])
        assert code == 2 and "--force" in err
        code, out, _ = _run_cli(["install-hook", str(tmp_path), "--force"])
        assert code == 0 and "installed" in out
    finally:
        git_scan.hook_path = original


def test_install_hook_into_real_temp_repo(tmp_path):
    import os
    repo = _make_repo(tmp_path)
    _write(repo / "app.js", "const a = 1;\n")
    _commit(repo, "clean")
    code, out, _ = _run_cli(["install-hook", str(repo)])
    assert code == 0 and "installed" in out
    hook = repo / ".git" / "hooks" / "pre-commit"
    assert hook.exists() and os.access(hook, os.X_OK)
    assert "scan-staged --fail-on high" in hook.read_text(encoding="utf-8")
    # Installing into a non-repository is a usage error, writes nothing.
    code, _, _ = _run_cli(["install-hook", str(tmp_path)])
    assert code == 2


def test_hook_script_blocks_staged_secret(tmp_path):
    import os
    import subprocess
    import sys
    import jshunter
    from jshunter.git_scan import hook_script
    repo = _make_repo(tmp_path)
    secret = "AKIA" + "FAKE" * 3 + "1234"
    _write(repo / "app.js", "const a = 1;\n")
    _commit(repo, "clean")
    script = _write(tmp_path / "pre-commit-script", hook_script())
    env = dict(os.environ)
    package_root = os.path.dirname(
        os.path.dirname(os.path.abspath(jshunter.__file__)))
    env["PYTHONPATH"] = package_root + os.pathsep + env.get("PYTHONPATH", "")
    # Clean staged content: hook passes.
    _write(repo / "app.js", "const a = 2;\n")
    _git(repo, "add", "app.js")
    proc = subprocess.run(["sh", str(script)], cwd=str(repo), env=env,
                          capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    # Staged fake secret: hook blocks, without printing the secret.
    _write(repo / "app.js", f'const k = "{secret}";\n')
    _git(repo, "add", "app.js")
    proc = subprocess.run(["sh", str(script)], cwd=str(repo), env=env,
                          capture_output=True, text=True)
    assert proc.returncode == 1
    assert "AWS Access Key ID" in proc.stdout
    assert secret not in proc.stdout + proc.stderr
    assert sys.executable  # silence unused-import style checkers


def test_entropy_threshold_override_and_bounds(tmp_path):
    # Entropy ~4.46, length 22: below the default 4.5 threshold.
    borderline = "aB3dF6hJ9kL2mN5pQ8rS1t"
    text = f'const x = "{borderline}";'
    assert "Generic High-Entropy String" not in types(text)
    lowered = analyze_text(text, entropy_threshold=4.4)
    assert "Generic High-Entropy String" in {f["type"] for f in lowered}
    assert borderline not in str(lowered)
    # Entropy exactly 5.0: a higher threshold suppresses it.
    strong = 'const sessionToken = "xK9mQ2vR7zL4pW8nB3jH6tY1sD5fG0aZ";'
    assert "Generic High-Entropy String" in types(strong)
    assert "Generic High-Entropy String" not in {
        f["type"] for f in analyze_text(strong, entropy_threshold=5.1)}
    # Vendor patterns are unaffected by the threshold.
    vendor = 'const a = "AKIA' + "FAKE" * 3 + '1234";'
    assert "AWS Access Key ID" in {
        f["type"] for f in analyze_text(vendor, entropy_threshold=6.0)}
    # Out-of-range values are rejected by the analyzer and the CLI.
    for bad in (2.9, 6.1):
        try:
            analyze_text(text, entropy_threshold=bad)
            raise AssertionError("out-of-range threshold must raise")
        except ValueError:
            pass
    _write(tmp_path / "app.js", text)
    code, out, _ = _run_cli(["scan-local", str(tmp_path),
                             "--entropy-threshold", "4.4"])
    assert code == 0 and "Generic High-Entropy String" in out
    assert borderline not in out
    for bad in ("2.9", "6.1", "banana"):
        try:
            _run_cli(["scan-local", str(tmp_path),
                      "--entropy-threshold", bad])
            raise AssertionError("CLI must reject bad threshold")
        except SystemExit as exc:  # argparse usage error
            assert exc.code == 2


def test_check_baseline_ci_mode(tmp_path):
    from jshunter.baseline import compare_baseline, load_baseline
    root = tmp_path / "proj"
    secret = "AKIA" + "FAKE" * 3 + "1234"
    _write(root / "src" / "app.js", f'const a = "{secret}";')
    baseline = tmp_path / "baseline.json"
    code, _, _ = _run_cli(["scan-local", str(root)]
                          + _write_baseline_args(baseline))
    assert code == 0
    # Nothing new: CI check passes and summarises.
    code, out, _ = _run_cli(["scan-local", str(root),
                             "--check-baseline", str(baseline)])
    assert code == 0
    assert "Baseline check: 0 new, 1 known (suppressed), 0 stale" in out
    # A new finding of ANY severity fails the check (no --fail-on).
    _write(root / "src" / "new.js", 'fetch("/api/v1/internal/export");')
    code, out, err = _run_cli(["scan-local", str(root),
                               "--check-baseline", str(baseline)])
    assert code == 1 and "1 new" in out and "new finding" in err
    # ...unless --fail-on narrows it to higher severities.
    code, out, _ = _run_cli(["scan-local", str(root),
                             "--check-baseline", str(baseline),
                             "--fail-on", "critical"])
    assert code == 0
    # Removing the baselined secret makes its entry stale (reported,
    # not a failure by itself once the new finding is also gone).
    (root / "src" / "new.js").unlink()
    _write(root / "src" / "app.js", "const a = 1;")
    code, out, _ = _run_cli(["scan-local", str(root),
                             "--check-baseline", str(baseline)])
    assert code == 0 and "1 stale baseline entry" in out
    comparison = compare_baseline([], load_baseline(str(baseline)))
    assert comparison["stale_count"] == 1
    assert comparison["new_count"] == 0
    # Combining baseline modes is a usage error; missing file too.
    code, _, _ = _run_cli(["scan-local", str(root),
                           "--check-baseline", str(baseline),
                           "--baseline", str(baseline)])
    assert code == 2
    code, _, _ = _run_cli(["scan-local", str(root),
                           "--check-baseline",
                           str(tmp_path / "missing.json")])
    assert code == 2
    assert secret not in baseline.read_text(encoding="utf-8")


# --- v1.5.0 -------------------------------------------------------------

_ENTROPY_WEAK = "xK9mQ2vR7zL4pW8nB3jH6tY1"        # 24 chars, entropy ~4.58
_ENTROPY_STRONG = "xK9mQ2vR7zL4pW8nB3jH6tY1sD5fG0aZ"  # 32 chars, entropy 5.0


def _entropy_finding(text):
    found = [f for f in analyze_text(text)
             if f["type"] == "Generic High-Entropy String"]
    assert len(found) == 1, found
    return found[0]


def test_entropy_context_secret_name_raises_confidence():
    neutral = _entropy_finding(f'const value = "{_ENTROPY_WEAK}";')
    assert (neutral["severity"], neutral["confidence"],
            neutral["context_signal"]) == ("medium", "low", "neutral")
    # Secret-like names raise severity and confidence one step...
    for text in (f'const signingKey = "{_ENTROPY_WEAK}";',
                 f'const accessToken = "{_ENTROPY_WEAK}";',
                 f'const cfg = {{"access_token": "{_ENTROPY_WEAK}"}};',
                 f'setHeader("x-api-key", "{_ENTROPY_WEAK}");',
                 f'const encryption_key = "{_ENTROPY_WEAK}";'):
        finding = _entropy_finding(text)
        assert (finding["severity"], finding["confidence"],
                finding["context_signal"]) == \
            ("high", "medium", "secret-name"), text
        assert _ENTROPY_WEAK not in str(finding)
    # ...but confidence is capped at medium even for a strong value:
    # no vendor format behind it, so never "high" confidence.
    strong = _entropy_finding(f'const sessionToken = "{_ENTROPY_STRONG}";')
    assert (strong["severity"], strong["confidence"]) == ("high", "medium")


def test_entropy_context_innocent_name_lowers_not_suppresses():
    # Innocent names downgrade a strong value to low/low but the
    # finding is still reported (never silently suppressed), and the
    # innocent signal wins over a secret word in the same name.
    for name in ("contentHash", "checksumValue", "uuidValue",
                 "exampleToken", "testFixture", "publicKey",
                 "passwordHash", "buildRevision", "sampleData"):
        finding = _entropy_finding(f'const {name} = "{_ENTROPY_STRONG}";')
        assert (finding["severity"], finding["confidence"],
                finding["context_signal"]) == \
            ("low", "low", "innocent-name"), name
        assert _ENTROPY_STRONG not in str(finding)
    # Integrity/etag contexts are public by design: excluded outright.
    for name in ("integrity", "etagValue"):
        assert "Generic High-Entropy String" not in types(
            f'const {name} = "{_ENTROPY_STRONG}";'), name


def test_entropy_context_false_positive_guards():
    from jshunter.analyzer import entropy_context_signal
    # Substrings do not count: word-boundary splitting only.
    assert entropy_context_signal("const latestValue = ") == "neutral"
    assert entropy_context_signal("const monkeyBusiness = ") == "neutral"
    assert entropy_context_signal("const contestEntry = ") == "neutral"
    # Earlier statements and comments do not leak into the signal.
    text = (f'const apiToken = compute();\n'
            f'const value = "{_ENTROPY_WEAK}";')
    assert _entropy_finding(text)["context_signal"] == "neutral"
    text = f'// the secret token goes here\nconst value = "{_ENTROPY_WEAK}";'
    assert _entropy_finding(text)["context_signal"] == "neutral"
    # A hash-named value in one statement does not downgrade the next.
    text = (f'const fileHash = "{_ENTROPY_STRONG}";\n'
            f'const signingKey = "{_ENTROPY_WEAK}";')
    signals = {f["context_signal"] for f in analyze_text(text)
               if f["type"] == "Generic High-Entropy String"}
    assert signals == {"innocent-name", "secret-name"}


def test_baseline_v2_reason_expiry_recorded_and_required(tmp_path):
    import json as _json
    from jshunter.baseline import load_baseline, write_baseline
    secret = "AKIA" + "FAKE" * 3 + "1234"
    findings = analyze_text(f'const a="{secret}";', source="src/app.js")
    path = tmp_path / "baseline.json"
    expires = _future_date(30)
    assert write_baseline(str(path), findings, reason=_BASELINE_REASON,
                          expires=expires) == 1
    document = _json.loads(path.read_text(encoding="utf-8"))
    assert document["version"] == 2
    entry = document["entries"][0]
    assert entry["reason"] == _BASELINE_REASON
    assert entry["expires"] == expires
    assert secret not in path.read_text(encoding="utf-8")
    assert load_baseline(str(path))[0]["reason"] == _BASELINE_REASON
    # Reason and expiry are mandatory and bounded at write time.
    for kwargs in ({"reason": "", "expires": expires},
                   {"reason": "   ", "expires": expires},
                   {"reason": "x" * 501, "expires": expires},
                   {"reason": "two\nlines", "expires": expires},
                   {"reason": _BASELINE_REASON, "expires": "2020-01-01"},
                   {"reason": _BASELINE_REASON,
                    "expires": _future_date(400)},
                   {"reason": _BASELINE_REASON, "expires": "30/01/2027"},
                   {"reason": _BASELINE_REASON, "expires": "2027-02-30"}):
        try:
            write_baseline(str(tmp_path / "bad.json"), findings, **kwargs)
            raise AssertionError(f"must reject {kwargs}")
        except ValueError:
            pass
    # CLI: writing without reason/expiry is a usage error, and the
    # flags without --write-baseline are too.
    root = tmp_path / "proj"
    _write(root / "app.js", f'const a="{secret}";')
    code, _, err = _run_cli(["scan-local", str(root),
                             "--write-baseline", str(path)])
    assert code == 2 and "--baseline-reason" in err
    code, _, _ = _run_cli(["scan-local", str(root),
                           "--baseline-reason", "orphan"])
    assert code == 2


def test_baseline_expired_entry_resurfaces_and_is_reported(tmp_path):
    import json as _json
    from jshunter.baseline import (apply_baseline, compare_baseline,
                                   load_baseline, write_baseline)
    secret = "AKIA" + "FAKE" * 3 + "1234"
    findings = analyze_text(f'const a="{secret}";', source="src/app.js")
    path = tmp_path / "baseline.json"
    write_baseline(str(path), findings, reason=_BASELINE_REASON,
                   expires="2026-01-10", today="2026-01-01")
    entries = load_baseline(str(path))
    # Valid through the expiry date inclusive, expired the day after.
    kept, suppressed = apply_baseline(findings, entries,
                                      today="2026-01-10")
    assert kept == [] and suppressed == 1
    kept, suppressed = apply_baseline(findings, entries,
                                      today="2026-01-11")
    assert len(kept) == 1 and suppressed == 0
    comparison = compare_baseline(findings, entries, today="2026-01-11")
    assert comparison["expired_count"] == 1
    assert comparison["expired_matched_count"] == 1
    assert comparison["legacy_count"] == 0
    assert comparison["expired_entries"][0]["expires"] == "2026-01-10"
    assert comparison["expired_entries"][0]["reason"] == _BASELINE_REASON
    assert secret not in str(comparison)
    # Through the CLI with a really-expired entry: the finding
    # resurfaces, --fail-on trips, and the expiry is reported in the
    # terminal notes and the JSON report.
    root = tmp_path / "proj"
    _write(root / "src" / "app.js", f'const a="{secret}";')
    expired_path = tmp_path / "expired.json"
    write_baseline(str(expired_path), findings, reason=_BASELINE_REASON,
                   expires=_future_date(-1), today=_future_date(-30))
    report = tmp_path / "report.json"
    code, out, _ = _run_cli(["scan-local", str(root),
                             "--baseline", str(expired_path),
                             "--fail-on", "critical",
                             "--json", str(report)])
    assert code == 1 and "AWS Access Key ID" in out
    assert "expired" in out and "no longer suppress" in out
    assert secret not in out
    document = _json.loads(report.read_text(encoding="utf-8"))
    assert document["baseline_expired_entries"][0]["matched"] is True
    code, out, _ = _run_cli(["scan-local", str(root),
                             "--check-baseline", str(expired_path)])
    assert code == 1 and "1 new" in out and "expired" in out


def test_baseline_legacy_v1_still_suppresses_and_is_reported(tmp_path):
    import json as _json
    from jshunter.baseline import (apply_baseline, compare_baseline,
                                   load_baseline)
    secret = "AKIA" + "FAKE" * 3 + "1234"
    findings = analyze_text(f'const a="{secret}";', source="src/app.js")
    finding = findings[0]
    legacy = tmp_path / "legacy.json"
    legacy.write_text(_json.dumps({
        "version": 1, "tool": "js-secret-hunter",
        "entries": [{name: finding[name] for name in
                     ("fingerprint", "type", "source", "line",
                      "severity")}]}), encoding="utf-8")
    entries = load_baseline(str(legacy))
    assert entries[0]["legacy"] is True
    kept, suppressed = apply_baseline(findings, entries)
    assert kept == [] and suppressed == 1
    comparison = compare_baseline(findings, entries)
    assert comparison["legacy_count"] == 1
    assert comparison["expired_count"] == 0
    # CLI: still suppresses (backward compatible) but says so, with
    # the migration path, in terminal and JSON.
    root = tmp_path / "proj"
    _write(root / "src" / "app.js", f'const a="{secret}";')
    report = tmp_path / "report.json"
    code, out, _ = _run_cli(["scan-local", str(root),
                             "--baseline", str(legacy),
                             "--fail-on", "critical",
                             "--json", str(report)])
    assert code == 0 and "Suppressed 1" in out
    assert "legacy v1" in out and "migrate" in out
    document = _json.loads(report.read_text(encoding="utf-8"))
    assert document["baseline_legacy_entries"] == 1


def test_baseline_v2_rejects_incomplete_or_duplicate_entries(tmp_path):
    import json as _json
    from jshunter.baseline import load_baseline
    good = {"fingerprint": "0123456789abcdef", "type": "X",
            "source": "a.js", "line": 1, "severity": "high",
            "reason": "accepted", "expires": _future_date(30)}
    variants = [
        {k: v for k, v in good.items() if k != "reason"},
        {k: v for k, v in good.items() if k != "expires"},
        {**good, "reason": "  "},
        {**good, "expires": "tomorrow"},
        {**good, "expires": "2027-02-30"},
        {**good, "surprise": True},
        {**good, "fingerprint": "not-hex"},
        {**good, "severity": "severe"},
    ]
    for entry in variants:
        path = _write(tmp_path / "bad.json", _json.dumps(
            {"version": 2, "entries": [entry]}))
        try:
            load_baseline(str(path))
            raise AssertionError(f"must reject {entry}")
        except ValueError:
            pass
    path = _write(tmp_path / "dup.json", _json.dumps(
        {"version": 2, "entries": [good, dict(good)]}))
    try:
        load_baseline(str(path))
        raise AssertionError("duplicate entries must raise")
    except ValueError:
        pass
    # The well-formed entry loads.
    path = _write(tmp_path / "good.json", _json.dumps(
        {"version": 2, "entries": [good]}))
    assert load_baseline(str(path))[0]["reason"] == "accepted"


def test_config_loads_applies_and_cli_overrides(tmp_path):
    root = tmp_path / "proj"
    # Borderline entropy (~4.46): only flagged with a lowered
    # threshold, which the config supplies along with the CI gate.
    _write(root / "app.js", 'const value = "aB3dF6hJ9kL2mN5pQ8rS1t";')
    config = _write(tmp_path / "jshunter.toml",
                    '[jshunter]\nentropy_threshold = 4.4\n'
                    'fail_on = "medium"\n')
    code, out, _ = _run_cli(["scan-local", str(root),
                             "--config", str(config)])
    assert code == 1 and "Generic High-Entropy String" in out
    # CLI overrides config: a higher threshold removes the finding.
    code, out, _ = _run_cli(["scan-local", str(root),
                             "--config", str(config),
                             "--entropy-threshold", "5.5"])
    assert code == 0 and "Generic High-Entropy String" not in out
    # CLI also overrides fail_on from config.
    _write(root / "app.js", 'fetch("/api/v1/internal/export");')
    config2 = _write(tmp_path / "gate.toml",
                     '[jshunter]\nfail_on = "critical"\n')
    code, _, _ = _run_cli(["scan-local", str(root),
                           "--config", str(config2)])
    assert code == 0
    code, _, _ = _run_cli(["scan-local", str(root),
                           "--config", str(config2),
                           "--fail-on", "info"])
    assert code == 1
    # Boolean config + CLI negation override.
    _write(root / "node_modules" / "pkg" / "x.js",
           'const b="sk_live_' + "FAKE" * 4 + '1234";')
    config3 = _write(tmp_path / "vendored.toml",
                     '[jshunter]\ninclude_vendored = true\n')
    code, out, _ = _run_cli(["scan-local", str(root),
                             "--config", str(config3)])
    assert "Stripe Live Secret Key" in out
    code, out, _ = _run_cli(["scan-local", str(root),
                             "--config", str(config3),
                             "--no-include-vendored"])
    assert "Stripe Live Secret Key" not in out
    # The shipped example config is valid as-is.
    from pathlib import Path
    from jshunter.config import load_config
    example = Path(__file__).resolve().parent.parent / "examples" \
        / "jshunter.toml"
    assert load_config(str(example)) == {
        "fail_on": "high", "entropy_threshold": 4.2}


def test_config_strict_validation(tmp_path):
    from jshunter.config import check_config_applies, load_config
    bad_documents = [
        '[jshunter]\nunknown_key = 1\n',
        '[other]\nfail_on = "high"\n',
        'fail_on = "high"\n',                       # no [jshunter] table
        '[jshunter]\nfail_on = "severe"\n',
        '[jshunter]\nfail_on = 3\n',
        '[jshunter]\nentropy_threshold = "high"\n',
        '[jshunter]\nentropy_threshold = 9.9\n',
        '[jshunter]\nmax_files = true\n',           # bool is not an int
        '[jshunter]\nmax_files = 0\n',
        '[jshunter]\nmax_files = 1.5\n',
        '[jshunter]\ninclude_vendored = "yes"\n',
        '[jshunter]\nbaseline = ""\n',
        '[jshunter]\ni_am_authorized = true\n',     # never configurable
        'this is not toml = =\n',
        '',
    ]
    for document in bad_documents:
        path = _write(tmp_path / "bad.toml", document)
        try:
            load_config(str(path))
            raise AssertionError(f"must reject config: {document!r}")
        except ValueError:
            pass
    try:
        load_config(str(tmp_path / "missing.toml"))
        raise AssertionError("missing config must raise")
    except ValueError:
        pass
    # A known key that does not apply to the command is an error,
    # not a silent no-op - via the API and through the CLI.
    config = _write(tmp_path / "local-only.toml",
                    '[jshunter]\nmax_bytes = 1000\n')
    try:
        check_config_applies(load_config(str(config)), "demo",
                             str(config))
        raise AssertionError("inapplicable key must raise")
    except ValueError:
        pass
    code, _, err = _run_cli(["demo", "--config", str(config)])
    assert code == 2 and "does not apply" in err
    code, _, _ = _run_cli(["demo", "--config",
                           str(tmp_path / "missing.toml")])
    assert code == 2


def test_json_schema_version_and_context_signal(tmp_path):
    import json as _json
    from jshunter.report import JSON_SCHEMA_VERSION, json_report, summarize
    findings = analyze_text(
        f'const sessionToken = "{_ENTROPY_STRONG}";', source="app.js")
    document = _json.loads(json_report(summarize(findings, "local", 1)))
    assert document["schema_version"] == JSON_SCHEMA_VERSION == 1
    assert document["tool_version"] == "1.5.0"
    assert document["results"][0]["context_signal"] == "secret-name"
    assert _ENTROPY_STRONG not in _json.dumps(document)
    # And through the CLI --json flag.
    report = tmp_path / "demo.json"
    code, _, _ = _run_cli(["demo", "--json", str(report)])
    assert code == 0
    document = _json.loads(report.read_text(encoding="utf-8"))
    assert document["schema_version"] == 1
    assert document["findings"] == len(document["results"]) >= 8


def test_html_interactive_standalone_and_escaped(tmp_path):
    from jshunter.report import html_report, summarize
    payload = '<script>alert("x")</script>'
    findings = [{
        "type": f"Evil {payload}", "severity": "critical",
        "confidence": "high", "description": f"desc {payload} & more",
        "source": f'"{payload}.js', "line": 3,
        "redacted": "abcd****(len=20)", "entropy": 4.5,
        "occurrences": 2, "fingerprint": "0123456789abcdef",
    }, {
        "type": "Generic High-Entropy String", "severity": "low",
        "confidence": "low", "description": "downgraded hash-like value",
        "source": "src/hash.js", "line": 1,
        "redacted": "xK9mQ2****(len=32)", "entropy": 5.0,
        "occurrences": 1, "fingerprint": "fedcba9876543210",
        "context_signal": "innocent-name",
    }]
    page = html_report(summarize(findings, f"target {payload}", 2,
                                 notes=[f"note {payload}"]))
    # Interactive controls: severity + confidence filters and search.
    for marker in ('id="filter-severity"', 'id="filter-confidence"',
                   'id="filter-search"', 'id="filter-reset"',
                   'id="filter-count"', "addEventListener",
                   'data-severity="critical"', 'data-confidence="low"',
                   "data-search=", "Showing 2 of 2"):
        assert marker in page, marker
    # Standalone: no external resources of any kind.
    for marker in ("http://", "https://", "<link", "src=", "@import",
                   "url("):
        assert marker not in page, marker
    assert page.count("<script>") == 1  # only the inline filter script
    # Full escaping: the payload never appears raw anywhere.
    assert payload not in page
    assert "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;" in page
    # Through the CLI flag on the demo.
    report = tmp_path / "demo.html"
    code, _, _ = _run_cli(["demo", "--html", str(report)])
    assert code == 0
    page = report.read_text(encoding="utf-8")
    assert 'id="filter-search"' in page
    assert "FAKEFAKEFAKEFAKE" not in page


def test_pyproject_version_matches_package():
    import tomllib
    from pathlib import Path
    import jshunter
    root = Path(__file__).resolve().parent.parent
    with open(root / "pyproject.toml", "rb") as handle:
        project = tomllib.load(handle)["project"]
    assert project["version"] == jshunter.__version__ == "1.5.0"
    assert project["dependencies"] == []  # stdlib only
