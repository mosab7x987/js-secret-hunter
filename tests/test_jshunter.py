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
