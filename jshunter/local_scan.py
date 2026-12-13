"""Local file/directory scanning: collect sources from disk, bounded.

Directories are walked in sorted order (deterministic results and
baselines), scanning files with web-source extensions. Vendored and
VCS/cache directories (``node_modules``, ``.git``, ...) and hidden
directories are pruned by default; symlinked directories are never
followed and symlinked files inside a walked tree are skipped, so a
scan cannot wander outside the tree it was pointed at. A file named
explicitly on the command line is scanned regardless of extension
(but still subject to the size and binary checks).

Source labels are paths relative to the scanned root, so reports and
baselines stay portable between machines. With several roots each
label is prefixed with the root as given, to keep them unambiguous.
``.map`` files contribute their embedded ``sourcesContent`` originals
(same rule as the fetcher); a map without ``sourcesContent``
contributes nothing.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from .fetcher import extract_sources_content

SCAN_EXTENSIONS = frozenset({
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts",
    ".json", ".html", ".htm", ".map",
})
SKIP_DIRS = frozenset({
    "node_modules", ".git", ".hg", ".svn", "__pycache__", ".venv",
    "venv", ".tox", ".mypy_cache", ".pytest_cache", "bower_components",
    "vendor",
})
DEFAULT_MAX_FILES = 500
DEFAULT_MAX_BYTES = 2_000_000
# Hard ceilings (v1.6.0) so a typo cannot turn a bounded scan into an
# unbounded one; the CLI and config file enforce the same ranges.
MAX_FILES_LIMIT = 100_000
MAX_BYTES_LIMIT = 100_000_000


@dataclass
class LocalScanResult:
    sources: list[tuple[str, str]] = field(default_factory=list)
    files_scanned: int = 0
    skipped_oversize: int = 0
    skipped_binary: int = 0
    skipped_unreadable: int = 0
    skipped_symlink: int = 0
    pruned_dirs: int = 0
    truncated: bool = False

    def notes(self) -> list[str]:
        notes = []
        skipped = []
        if self.skipped_oversize:
            skipped.append(f"{self.skipped_oversize} oversize")
        if self.skipped_binary:
            skipped.append(f"{self.skipped_binary} binary")
        if self.skipped_unreadable:
            skipped.append(f"{self.skipped_unreadable} unreadable")
        if self.skipped_symlink:
            skipped.append(f"{self.skipped_symlink} symlinked")
        if skipped:
            notes.append("Skipped files: " + ", ".join(skipped))
        if self.pruned_dirs:
            notes.append(
                f"Pruned {self.pruned_dirs} vendored/VCS/hidden "
                "directories (use --include-vendored to scan them)")
        if self.truncated:
            notes.append("File limit reached; remaining files were not "
                         "scanned (raise --max-files)")
        return notes


def _read_source(path: Path, label: str, max_bytes: int,
                 result: LocalScanResult) -> None:
    """Read one file into ``result`` (a .map may yield several sources)."""
    try:
        if path.stat().st_size > max_bytes:
            result.skipped_oversize += 1
            return
        raw = path.read_bytes()
    except OSError:
        result.skipped_unreadable += 1
        return
    if b"\x00" in raw[:8192]:
        result.skipped_binary += 1
        return
    text = raw[:max_bytes].decode("utf-8", errors="replace")
    result.files_scanned += 1
    if path.suffix.lower() == ".map":
        result.sources.extend(extract_sources_content(text, label))
    else:
        result.sources.append((label, text))


def collect_local_sources(paths: list[str],
                          max_files: int = DEFAULT_MAX_FILES,
                          max_bytes: int = DEFAULT_MAX_BYTES,
                          include_vendored: bool = False
                          ) -> LocalScanResult:
    """Collect ``(relative_label, text)`` sources from files/dirs.

    Raises ValueError for a path that does not exist or is neither a
    regular file nor a directory. At most ``max_files`` files are read
    (sources unpacked from a source map also count towards the cap);
    hitting the cap sets ``truncated`` instead of failing.
    """
    if not 1 <= max_files <= MAX_FILES_LIMIT:
        raise ValueError(
            f"--max-files must be between 1 and {MAX_FILES_LIMIT}")
    if not 1 <= max_bytes <= MAX_BYTES_LIMIT:
        raise ValueError(
            f"--max-bytes must be between 1 and {MAX_BYTES_LIMIT}")
    result = LocalScanResult()
    multiple_roots = len(paths) > 1

    def at_cap() -> bool:
        return result.files_scanned >= max_files \
            or len(result.sources) >= max_files

    for given in paths:
        root = Path(given)
        if not root.exists():
            raise ValueError(f"path does not exist: {given}")
        prefix = f"{given.rstrip('/')}/" if multiple_roots else ""
        if root.is_file():
            if at_cap():
                result.truncated = True
                continue
            # Keep the path as given when relative; never leak an
            # absolute path into reports/baselines.
            label = root.name if root.is_absolute() else given
            _read_source(root, label, max_bytes, result)
            continue
        if not root.is_dir():
            raise ValueError(f"not a file or directory: {given}")
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames.sort()
            kept_dirs = []
            for dirname in dirnames:
                full = Path(dirpath) / dirname
                if full.is_symlink():
                    result.skipped_symlink += 1
                    continue
                if not include_vendored and (
                        dirname in SKIP_DIRS or dirname.startswith(".")):
                    result.pruned_dirs += 1
                    continue
                kept_dirs.append(dirname)
            dirnames[:] = kept_dirs
            for filename in sorted(filenames):
                path = Path(dirpath) / filename
                if path.suffix.lower() not in SCAN_EXTENSIONS:
                    continue
                if path.is_symlink():
                    result.skipped_symlink += 1
                    continue
                if at_cap():
                    result.truncated = True
                    return result
                relative = path.relative_to(root).as_posix()
                _read_source(path, f"{prefix}{relative}", max_bytes, result)
    if len(result.sources) > max_files:
        result.sources = result.sources[:max_files]
        result.truncated = True
    return result
