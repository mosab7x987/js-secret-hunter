"""Bounded same-origin JavaScript fetcher (stdlib only)."""
from __future__ import annotations

import re
import urllib.parse
import urllib.request

_SCRIPT_SRC = re.compile(r"<script[^>]+src\s*=\s*[\"']([^\"']+)[\"']", re.I)
USER_AGENT = "JS-Secret-Hunter/1.1 (+authorized security research)"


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


def fetch_js_sources(url: str, max_files: int = 50,
                     max_bytes: int = 2_000_000,
                     timeout: float = 15.0) -> list[tuple[str, str]]:
    """Return [(source_url, js_text)] for a page's same-origin scripts.

    If ``url`` itself points to a .js file it is fetched directly. Inline
    scripts on the page are included as ``<page>#inline``. Fetching is
    bounded by file count and per-file size; failures are skipped.
    """
    sources: list[tuple[str, str]] = []
    if urllib.parse.urlparse(url).path.lower().endswith(".js"):
        text, final_url = _fetch_with_final_url(url, max_bytes, timeout)
        if _origin(final_url) != _origin(url):
            return []  # redirected off-origin: do not process foreign code
        return [(final_url, text)]

    page, final_url = _fetch_with_final_url(url, max_bytes, timeout)
    if _origin(final_url) != _origin(url):
        return []  # page redirected off-origin: stay within the target origin
    url = final_url
    inline = re.findall(r"<script(?![^>]+src)[^>]*>(.*?)</script>",
                        page, re.I | re.S)
    inline_text = "\n".join(chunk for chunk in inline if chunk.strip())
    if inline_text.strip():
        sources.append((f"{url}#inline", inline_text))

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
            sources.append((final_url, text))
        except Exception:
            continue  # a dead asset should not kill the scan
    return sources
