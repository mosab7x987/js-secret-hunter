"""Local Git integration: history scan, staged scan, pre-commit hook.

Everything here is local and explicit: history/staged scans only read a
repository the user points at, and the pre-commit hook is written only
by the explicit ``install-hook`` command - never automatically.

History scanning reads ``git log -p -U0`` patches and analyzes *added*
lines only, so a secret is reported at the commit that introduced it,
with the file path, the new-file line number and the abbreviated
commit hash. Findings are the usual redacted dicts plus a ``commit``
field; the secret itself never appears in output, notes or errors.

Honest limits: only the current branch history (``HEAD``) is scanned
unless ``--all`` is given; merge commits produce no patch in
``git log -p`` and are not diffed; binary files have no patch and are
skipped; a secret that only ever appears on *removed* lines (added
before the scanned range) is missed; per-commit patches larger than
the configured cap are truncated and counted in the notes.
"""
from __future__ import annotations

import os
import re
import stat
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from .analyzer import analyze_text

DEFAULT_MAX_COMMITS = 100
MAX_COMMITS_LIMIT = 5000
DEFAULT_MAX_PATCH_BYTES = 1_000_000
MIN_PATCH_BYTES = 1024
MAX_PATCH_BYTES_LIMIT = 10_000_000
# Per-git-invocation timeout (v1.6.0, adjustable via --timeout).
# History scanning streams `git log -p` and has no whole-scan
# wall-clock limit; it is bounded by commit count and per-commit
# patch size instead.
DEFAULT_TIMEOUT = 120.0
MAX_TIMEOUT = 600.0


def validate_timeout(timeout: float) -> None:
    if not 0 < timeout <= MAX_TIMEOUT:
        raise ValueError(
            f"--timeout must be greater than 0 and at most "
            f"{MAX_TIMEOUT:g} seconds")

_HOOK_MARKER = "# js-secret-hunter pre-commit hook"
_COMMIT_MARKER = "\x1eJSHUNTER-COMMIT\x1f"
_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


@dataclass
class GitHistoryResult:
    findings: list[dict] = field(default_factory=list)
    commits_scanned: int = 0
    files_scanned: int = 0
    truncated_commits: int = 0

    def notes(self) -> list[str]:
        notes = [f"Scanned added lines from {self.commits_scanned} "
                 "commit(s); merge diffs and binary files are not "
                 "scanned"]
        if self.truncated_commits:
            notes.append(
                f"{self.truncated_commits} commit patch(es) exceeded "
                "the per-commit size cap and were truncated "
                "(raise --max-patch-bytes)")
        return notes


def _git(repo: str, args: list[str],
         timeout: float = DEFAULT_TIMEOUT) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", repo, *args],
                          capture_output=True, text=True,
                          timeout=timeout)


def require_repo(path: str, timeout: float = DEFAULT_TIMEOUT) -> None:
    """Raise ValueError unless ``path`` is inside a Git work tree."""
    if not Path(path).is_dir():
        raise ValueError(f"not a directory: {path}")
    try:
        proc = _git(path, ["rev-parse", "--git-dir"], timeout=timeout)
    except FileNotFoundError:
        raise ValueError("git executable not found on PATH") from None
    except subprocess.TimeoutExpired:
        raise ValueError("git rev-parse timed out") from None
    if proc.returncode != 0:
        raise ValueError(f"not a git repository: {path}")


def _validate_history_bounds(max_commits: int, max_patch_bytes: int) -> None:
    if not 1 <= max_commits <= MAX_COMMITS_LIMIT:
        raise ValueError(
            f"--max-commits must be between 1 and {MAX_COMMITS_LIMIT}")
    if not MIN_PATCH_BYTES <= max_patch_bytes <= MAX_PATCH_BYTES_LIMIT:
        raise ValueError(
            f"--max-patch-bytes must be between {MIN_PATCH_BYTES} and "
            f"{MAX_PATCH_BYTES_LIMIT}")


def scan_git_history(path: str = ".",
                     max_commits: int = DEFAULT_MAX_COMMITS,
                     max_patch_bytes: int = DEFAULT_MAX_PATCH_BYTES,
                     all_refs: bool = False,
                     entropy_threshold: float | None = None,
                     timeout: float = DEFAULT_TIMEOUT
                     ) -> GitHistoryResult:
    """Scan added lines in recent commit patches of a local repository.

    Bounded by ``max_commits`` and by ``max_patch_bytes`` per commit
    (larger patches are truncated, and the truncation is reported).
    Raises ValueError for a non-repository, an empty repository, or
    out-of-range bounds.
    """
    _validate_history_bounds(max_commits, max_patch_bytes)
    validate_timeout(timeout)
    require_repo(path, timeout=timeout)
    args = ["log", f"--max-count={max_commits}", "-p", "-U0",
            "--no-color", "--no-ext-diff", "--no-textconv",
            f"--format={_COMMIT_MARKER}%H%x1f%h"]
    if all_refs:
        args.append("--all")
    result = GitHistoryResult()
    # Current (commit, file) accumulation of added lines with their
    # new-file line numbers, flushed when the file/commit changes.
    state: dict = {}

    def flush() -> None:
        lines = state.get("lines") or []
        if lines and state.get("file"):
            result.files_scanned += 1
            text = "\n".join(line for _, line in lines)
            for finding in analyze_text(
                    text, source=state["file"],
                    entropy_threshold=entropy_threshold):
                index = min(finding["line"], len(lines)) - 1
                finding["line"] = lines[index][0]
                finding["commit"] = state["short"]
                result.findings.append(finding)
        state["lines"] = []

    try:
        proc = subprocess.Popen(
            ["git", "-C", path, *args],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except FileNotFoundError:
        raise ValueError("git executable not found on PATH") from None
    assert proc.stdout is not None
    patch_bytes = 0
    truncating = False
    saw_commit = False
    for raw in proc.stdout:
        line = raw.decode("utf-8", errors="replace").rstrip("\n")
        if line.startswith(_COMMIT_MARKER):
            flush()
            _, _, short = line[len(_COMMIT_MARKER):].partition("\x1f")
            state.update(file=None, short=short.strip(), lines=[])
            result.commits_scanned += 1
            patch_bytes = 0
            truncating = False
            saw_commit = True
            continue
        if not saw_commit:
            continue
        patch_bytes += len(raw)
        if patch_bytes > max_patch_bytes:
            if not truncating:
                truncating = True
                result.truncated_commits += 1
                flush()
            continue  # discard the rest of this commit's patch
        if line.startswith("diff --git "):
            flush()
            state["file"] = None
            state["new_line"] = None
        elif line.startswith("+++ "):
            target = line[4:].strip()
            if target == "/dev/null":
                state["file"] = None
            else:
                # Strip the b/ prefix; git quotes unusual paths.
                if target.startswith('"') and target.endswith('"'):
                    target = target[1:-1]
                state["file"] = target[2:] if target.startswith("b/") \
                    else target
        elif line.startswith("@@"):
            match = _HUNK.match(line)
            state["new_line"] = int(match.group(1)) if match else None
        elif state.get("file") and state.get("new_line") is not None:
            if line.startswith("+"):
                state["lines"].append((state["new_line"], line[1:]))
                state["new_line"] += 1
            elif line.startswith("-") or line.startswith("\\"):
                pass  # removed line / "\ No newline" marker
            else:
                state["new_line"] += 1  # context (none with -U0, be safe)
    flush()
    stderr = proc.stderr.read().decode("utf-8", errors="replace") \
        if proc.stderr else ""
    if proc.wait() != 0:
        # Never echo patch content; git's own message names refs/paths.
        detail = stderr.strip().splitlines()
        raise ValueError(
            "git log failed (empty repository?): "
            + (detail[-1] if detail else "unknown error"))
    if result.commits_scanned == 0:
        raise ValueError(f"no commits found in repository: {path}")
    # Dedupe within a commit+file (same value added twice there), but
    # keep separate reports per commit: each introduction matters.
    merged: dict[tuple, dict] = {}
    for finding in result.findings:
        key = (finding["commit"], finding["type"], finding["redacted"],
               finding["source"])
        existing = merged.get(key)
        if existing is None:
            merged[key] = finding
        else:
            existing["occurrences"] = existing.get("occurrences", 1) + \
                finding.get("occurrences", 1)
            existing["line"] = min(existing["line"], finding["line"])
    result.findings = list(merged.values())
    return result


@dataclass
class StagedResult:
    findings: list[dict] = field(default_factory=list)
    files_scanned: int = 0
    skipped_oversize: int = 0
    skipped_binary: int = 0
    truncated: bool = False

    def notes(self) -> list[str]:
        notes = []
        if self.skipped_oversize or self.skipped_binary:
            notes.append(f"Skipped staged files: "
                         f"{self.skipped_oversize} oversize, "
                         f"{self.skipped_binary} binary")
        if self.truncated:
            notes.append("Staged file limit reached; remaining files "
                         "were not scanned (raise --max-files)")
        return notes


def scan_staged(path: str = ".", max_files: int = 500,
                max_bytes: int = 2_000_000,
                entropy_threshold: float | None = None,
                timeout: float = DEFAULT_TIMEOUT) -> StagedResult:
    """Scan the staged (index) content of a local repository.

    Reads blobs from the index, not the working tree, so what is
    scanned is exactly what would be committed. Bounded like the
    local scan; binary/oversize staged files are skipped and counted.
    """
    if not 1 <= max_files <= 100_000:
        raise ValueError("--max-files must be between 1 and 100000")
    if not 1 <= max_bytes <= 100_000_000:
        raise ValueError("--max-bytes must be between 1 and 100000000")
    validate_timeout(timeout)
    require_repo(path, timeout=timeout)
    proc = subprocess.run(
        ["git", "-C", path, "diff", "--cached", "--name-only", "-z",
         "--diff-filter=ACM"],
        capture_output=True, timeout=timeout)
    if proc.returncode != 0:
        raise ValueError("git diff --cached failed")
    names = [n.decode("utf-8", errors="replace")
             for n in proc.stdout.split(b"\x00") if n]
    result = StagedResult()
    for name in names:
        if result.files_scanned >= max_files:
            result.truncated = True
            break
        # Resolve the index blob id, check its size first so an
        # oversize staged blob is never read into memory whole, then
        # read that exact blob.
        entry = _git(path, ["ls-files", "-s", "--", name],
                     timeout=timeout)
        parts = entry.stdout.split()
        if entry.returncode != 0 or len(parts) < 2:
            continue
        size_proc = _git(path, ["cat-file", "-s", parts[1]],
                         timeout=timeout)
        try:
            blob_size = int(size_proc.stdout.strip())
        except ValueError:
            continue
        if size_proc.returncode != 0:
            continue
        if blob_size > max_bytes:
            result.skipped_oversize += 1
            continue
        blob = subprocess.run(
            ["git", "-C", path, "cat-file", "blob", parts[1]],
            capture_output=True, timeout=timeout)
        if blob.returncode != 0:
            continue
        if len(blob.stdout) > max_bytes:
            result.skipped_oversize += 1
            continue
        if b"\x00" in blob.stdout[:8192]:
            result.skipped_binary += 1
            continue
        result.files_scanned += 1
        text = blob.stdout.decode("utf-8", errors="replace")
        result.findings.extend(analyze_text(
            text, source=name, entropy_threshold=entropy_threshold))
    return result


def hook_path(path: str = ".") -> Path:
    """Absolute path of the repo's ``.git/hooks/pre-commit``.

    Always the git directory's hooks folder (like the ``pre-commit``
    tool). If ``core.hooksPath`` is configured, git looks there
    instead and this hook will not run until that setting is removed
    or the file is moved - the CLI warns about that case.
    """
    require_repo(path)
    proc = _git(path, ["rev-parse", "--absolute-git-dir"])
    if proc.returncode != 0:
        raise ValueError("could not resolve git directory")
    return Path(proc.stdout.strip()) / "hooks" / "pre-commit"


def configured_hooks_path(path: str = ".") -> str | None:
    """The configured ``core.hooksPath``, if any."""
    proc = _git(path, ["config", "--get", "core.hooksPath"])
    value = proc.stdout.strip()
    return value if proc.returncode == 0 and value else None


def hook_script(fail_on: str = "high",
                command: str = "python3 -m jshunter") -> str:
    """The pre-commit hook body: scan staged content, fail on findings."""
    if "\n" in command or "\r" in command or not command.strip():
        raise ValueError("--command must be a single non-empty line")
    return (
        "#!/bin/sh\n"
        f"{_HOOK_MARKER} (installed explicitly via "
        "`jshunter install-hook`)\n"
        "# Scans staged content for exposed secrets. Remove this file to\n"
        "# uninstall; `git commit --no-verify` bypasses it once.\n"
        f'exec {command} scan-staged --fail-on {fail_on}\n'
    )


def install_hook(path: str = ".", force: bool = False,
                 fail_on: str = "high",
                 command: str = "python3 -m jshunter") -> Path:
    """Write the pre-commit hook; refuse to overwrite without ``force``.

    Only ever called from the explicit ``install-hook`` command.
    Returns the hook path written.
    """
    target = hook_path(path)
    if target.exists() or target.is_symlink():
        if not force:
            raise ValueError(
                f"a pre-commit hook already exists at {target}; "
                "refusing to overwrite it (pass --force to replace it)")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(hook_script(fail_on=fail_on, command=command),
                      encoding="utf-8")
    os.chmod(target, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP
             | stat.S_IROTH | stat.S_IXOTH)  # 0o755
    return target
