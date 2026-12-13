"""Bounded same-origin JavaScript fetcher (stdlib only).

Also follows ``sourceMappingURL`` comments to same-origin source maps and
returns their embedded ``sourcesContent`` as extra sources, since original
(unminified) sources often contain the secrets the bundle only hints at.
Maps without ``sourcesContent`` are skipped: the raw ``mappings`` blob is
not scanned, as it is mostly VLQ noise.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
import urllib.parse
import urllib.request

_SCRIPT_SRC = re.compile(r"<script[^>]+src\s*=\s*[\"']([^\"']+)[\"']", re.I)
_SOURCE_MAP = re.compile(r"//[#@]\s*sourceMappingURL=(\S+)")
USER_AGENT = "JS-Secret-Hunter/1.6 (+authorized security research)"
# Resource bounds (v1.6.0): every fetch is capped per response and by
# a per-request timeout; the scan as a whole is capped by file count
# (source-map originals count towards it). There is deliberately no
# whole-scan wall-clock limit: worst case is roughly
# max_files x timeout, so lower both for untrusted/slow targets.
# Responses larger than max_bytes are truncated to max_bytes before
# analysis (the tail is not scanned and truncation is not reported
# per file - a documented limitation).
DEFAULT_MAX_FILES = 50
DEFAULT_MAX_BYTES = 2_000_000
DEFAULT_TIMEOUT = 15.0
MAX_FILES_LIMIT = 100_000
MAX_BYTES_LIMIT = 100_000_000
MAX_TIMEOUT = 120.0


def validate_fetch_limits(max_files: int, max_bytes: int,
                          timeout: float) -> None:
    """Reject out-of-range resource limits instead of scanning anyway."""
    if not 1 <= max_files <= MAX_FILES_LIMIT:
        raise ValueError(
            f"--max-files must be between 1 and {MAX_FILES_LIMIT}")
    if not 1 <= max_bytes <= MAX_BYTES_LIMIT:
        raise ValueError(
            f"--max-bytes must be between 1 and {MAX_BYTES_LIMIT}")
    if not 0 < timeout <= MAX_TIMEOUT:
        raise ValueError(
            f"--timeout must be greater than 0 and at most "
            f"{MAX_TIMEOUT:g} seconds")


def _origin(url: str) -> tuple[str, str]:
    parsed = urllib.parse.urlparse(url)
    return (parsed.scheme.lower(), parsed.netloc.lower())


def _fetch(url: str, max_bytes: int, timeout: float) -> str:
    text, _final_url = _fetch_with_final_url(url, max_bytes, timeout)
    return text


def _fetch_with_final_url(url: str, max_bytes: int,
                          timeout: float) -> tuple[str, str]:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        raw = response.read(max_bytes + 1)
        final_url = response.geturl()
    return raw[:max_bytes].decode("utf-8", errors="replace"), final_url


def _clean_label(name: str) -> str:
    """Source names come from the map; keep labels single-line and bounded."""
    return re.sub(r"[\x00-\x1f\x7f]", "?", str(name))[:200]


def extract_sources_content(map_text: str,
                            map_label: str) -> list[tuple[str, str]]:
    """Return [(label, original_source)] from a source map's sourcesContent."""
    try:
        data = json.loads(map_text)
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    names = data.get("sources") or []
    contents = data.get("sourcesContent") or []
    if not isinstance(contents, list):
        return []
    out: list[tuple[str, str]] = []
    for index, content in enumerate(contents):
        if not isinstance(content, str) or not content.strip():
            continue
        name = names[index] if index < len(names) and \
            isinstance(names[index], str) else f"source-{index}"
        out.append((f"{map_label}#{_clean_label(name)}", content))
    return out


def _decode_data_uri_map(uri: str, max_bytes: int) -> str | None:
    """Decode an inline ``data:`` source map, bounded by max_bytes."""
    header, _, payload = uri.partition(",")
    if not payload or len(payload) > max_bytes * 2:
        return None
    try:
        if header.lower().endswith(";base64"):
            raw = base64.b64decode(payload, validate=False)
            return raw[:max_bytes].decode("utf-8", errors="replace")
        return urllib.parse.unquote(payload)[:max_bytes]
    except (binascii.Error, ValueError):
        return None


def _source_map_sources(js_url: str, js_text: str, max_bytes: int,
                        timeout: float,
                        seen_maps: set[str]) -> list[tuple[str, str]]:
    """sourcesContent for the (last) sourceMappingURL in one JS file.

    Same-origin only, including after redirects - the same rule as scripts.
    Inline ``data:`` maps need no fetch and are decoded locally.
    """
    refs = _SOURCE_MAP.findall(js_text)
    if not refs:
        return []
    ref = refs[-1].strip().strip("\"'").rstrip("*/")
    if ref.lower().startswith("data:"):
        map_text = _decode_data_uri_map(ref, max_bytes)
        if map_text is None:
            return []
        return extract_sources_content(map_text, f"{js_url}#inline-map")
    absolute = urllib.parse.urljoin(js_url, ref)
    if _origin(absolute) != _origin(js_url):
        return []  # cross-origin map: out of scope
    if absolute in seen_maps:
        return []
    seen_maps.add(absolute)
    try:
        map_text, final_url = _fetch_with_final_url(absolute, max_bytes,
                                                    timeout)
    except Exception:
        return []  # a dead map should not kill the scan
    if _origin(final_url) != _origin(absolute):
        return []  # map redirected off-origin
    return extract_sources_content(map_text, final_url)


def fetch_js_sources(url: str, max_files: int = DEFAULT_MAX_FILES,
                     max_bytes: int = DEFAULT_MAX_BYTES,
                     timeout: float = DEFAULT_TIMEOUT,
                     include_source_maps: bool = True
                     ) -> list[tuple[str, str]]:
    """Return [(source_url, js_text)] for a page's same-origin scripts.

    If ``url`` itself points to a .js file it is fetched directly, and a
    .map URL is unpacked to its sourcesContent. Inline scripts on the page
    are included as ``<page>#inline``. With ``include_source_maps`` each
    script's same-origin source map contributes its original sources too.
    Fetching is bounded by file count (maps' sources count towards it) and
    per-file size; failures are skipped.
    """
    validate_fetch_limits(max_files, max_bytes, timeout)
    sources: list[tuple[str, str]] = []
    seen_maps: set[str] = set()

    def add(source_url: str, text: str) -> None:
        if len(sources) >= max_files:
            return
        sources.append((source_url, text))
        if not include_source_maps:
            return
        for label, original in _source_map_sources(
                source_url, text, max_bytes, timeout, seen_maps):
            if len(sources) >= max_files:
                break
            sources.append((label, original))

    path = urllib.parse.urlparse(url).path.lower()
    if path.endswith(".map"):
        text, final_url = _fetch_with_final_url(url, max_bytes, timeout)
        if _origin(final_url) != _origin(url):
            return []
        return extract_sources_content(text, final_url)[:max_files]
    if path.endswith(".js"):
        text, final_url = _fetch_with_final_url(url, max_bytes, timeout)
        if _origin(final_url) != _origin(url):
            return []  # redirected off-origin: do not process foreign code
        add(final_url, text)
        return sources

    page, final_url = _fetch_with_final_url(url, max_bytes, timeout)
    if _origin(final_url) != _origin(url):
        return []  # page redirected off-origin: stay within the target origin
    url = final_url
    inline = re.findall(r"<script(?![^>]+src)[^>]*>(.*?)</script>",
                        page, re.I | re.S)
    inline_text = "\n".join(chunk for chunk in inline if chunk.strip())
    if inline_text.strip():
        add(f"{url}#inline", inline_text)

    origin = urllib.parse.urlparse(url)
    seen: set[str] = set()
    for src in _SCRIPT_SRC.findall(page):
        absolute = urllib.parse.urljoin(url, src)
        parsed = urllib.parse.urlparse(absolute)
        if (parsed.scheme, parsed.netloc) != (origin.scheme, origin.netloc):
            continue  # same-origin only
        if absolute in seen or len(sources) >= max_files:
            continue
        seen.add(absolute)
        try:
            text, final_url = _fetch_with_final_url(absolute, max_bytes, timeout)
            if _origin(final_url) != _origin(absolute):
                continue  # script redirected off-origin
            add(final_url, text)
        except Exception:
            continue  # a dead asset should not kill the scan
    return sources
