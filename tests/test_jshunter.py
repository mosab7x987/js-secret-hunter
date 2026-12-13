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
