"""Optional TOML configuration file (``--config FILE``, v1.5.0).

The file is only ever loaded when explicitly named on the command
line - there is no auto-discovery, so a config sitting in a scanned
repository cannot silently change how it is scanned. Example::

    # jshunter.toml
    [jshunter]
    fail_on = "high"
    entropy_threshold = 4.2
    max_files = 200
    baseline = "baseline.json"

Validation is strict: the only table allowed is ``[jshunter]``, the
only keys allowed are the ones below, and every value is type- and
range-checked (a string where a number belongs, an unknown severity,
an out-of-range threshold or an empty path are all errors, never
silently ignored). A key that does not apply to the command being run
(e.g. ``max_bytes`` with ``demo``) is also an error, so a shared
config cannot half-apply without anyone noticing.

Command-line flags always override the config file; the config file
overrides the built-in defaults. Deliberately *not* configurable:
the target URL/paths, ``--i-am-authorized`` (authorization is a
per-run human decision), ``--write-baseline`` and its
reason/expiry (writing an allowlist is a deliberate act), and
``install-hook`` (never run from a config file).

Parsing uses the standard-library ``tomllib``, so ``--config``
requires Python 3.11+; the rest of the tool still runs on 3.10.
"""
from __future__ import annotations

import os

from .analyzer import ENTROPY_THRESHOLD_MAX, ENTROPY_THRESHOLD_MIN

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    tomllib = None  # type: ignore[assignment]

MAX_CONFIG_BYTES = 65_536
_SEVERITIES = ("critical", "high", "medium", "low", "info")

# key -> (kind, commands it applies to). Kinds are validated in
# _validate_value. Command names are the canonical subcommand names
# (aliases are normalized by the CLI before this is consulted).
_SCAN_COMMANDS = ("scan", "scan-local", "scan-git-history",
                  "scan-staged", "demo")
_REPORT_COMMANDS = ("scan", "scan-local", "scan-git-history", "demo")
CONFIG_KEYS: dict[str, tuple[str, tuple[str, ...]]] = {
    "fail_on": ("severity", _SCAN_COMMANDS),
    "entropy_threshold": ("entropy", _SCAN_COMMANDS),
    "max_files": ("max_files", ("scan", "scan-local", "scan-staged")),
    "max_bytes": ("max_bytes", ("scan", "scan-local", "scan-staged")),
    "timeout": ("timeout", ("scan", "scan-git-history", "scan-staged")),
    "max_commits": ("max_commits", ("scan-git-history",)),
    "max_patch_bytes": ("max_patch_bytes", ("scan-git-history",)),
    "include_vendored": ("bool", ("scan-local",)),
    "source_maps": ("bool", ("scan",)),
    "json": ("path", _REPORT_COMMANDS),
    "html": ("path", _REPORT_COMMANDS),
    "sarif": ("path", _REPORT_COMMANDS),
    "baseline": ("path", _REPORT_COMMANDS),
    "check_baseline": ("path", _REPORT_COMMANDS),
}


def _validate_value(key: str, kind: str, value: object,
                    path: str) -> object:
    where = f"config {path}: {key}"
    if kind == "bool":
        if not isinstance(value, bool):
            raise ValueError(f"{where} must be true or false, "
                             f"got {value!r}")
        return value
    if kind == "severity":
        if value not in _SEVERITIES:
            raise ValueError(
                f"{where} must be one of {', '.join(_SEVERITIES)}, "
                f"got {value!r}")
        return value
    if kind == "path":
        if not isinstance(value, str) or not value.strip() \
                or "\x00" in value:
            raise ValueError(f"{where} must be a non-empty path string")
        return value
    if kind == "timeout":
        if isinstance(value, bool) \
                or not isinstance(value, (int, float)):
            raise ValueError(f"{where} must be a number of seconds, "
                             f"got {value!r}")
        number = float(value)
        # Per-command ceilings differ (120s fetch, 600s git); the CLI
        # re-validates against the command being run.
        if not 0 < number <= 600:
            raise ValueError(
                f"{where} must be greater than 0 and at most 600 "
                "seconds")
        return number
    if kind == "entropy":
        if isinstance(value, bool) \
                or not isinstance(value, (int, float)):
            raise ValueError(f"{where} must be a number, got {value!r}")
        number = float(value)
        if not ENTROPY_THRESHOLD_MIN <= number <= ENTROPY_THRESHOLD_MAX:
            raise ValueError(
                f"{where} must be between {ENTROPY_THRESHOLD_MIN} and "
                f"{ENTROPY_THRESHOLD_MAX} bits per character")
        return number
    # Integer bounds mirror the CLI / scanner limits.
    bounds = {
        "max_files": (1, 100_000),
        "max_bytes": (1, 100_000_000),
        "max_commits": (1, 5_000),
        "max_patch_bytes": (1_024, 10_000_000),
    }[kind]
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{where} must be an integer, got {value!r}")
    if not bounds[0] <= value <= bounds[1]:
        raise ValueError(
            f"{where} must be between {bounds[0]} and {bounds[1]}")
    return value


def load_config(path: str) -> dict:
    """Load and strictly validate a TOML config file.

    Returns a dict of validated ``key -> value`` for the keys present.
    Raises ValueError on any problem (missing/oversize file, invalid
    TOML, unknown table/key, wrong type, out-of-range value).
    """
    if tomllib is None:
        raise ValueError(
            "--config requires Python 3.11+ (standard-library "
            "tomllib); this interpreter is older - pass the options "
            "as command-line flags instead")
    try:
        if os.path.getsize(path) > MAX_CONFIG_BYTES:
            raise ValueError(
                f"config {path} is larger than {MAX_CONFIG_BYTES} "
                "bytes; refusing to load it")
        with open(path, "rb") as handle:
            document = tomllib.load(handle)
    except OSError as exc:
        raise ValueError(f"could not read config {path}: {exc}") from None
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"config {path} is not valid TOML: {exc}") \
            from None
    if not isinstance(document, dict) or set(document) != {"jshunter"} \
            or not isinstance(document["jshunter"], dict):
        raise ValueError(
            f"config {path}: expected exactly one [jshunter] table "
            "with the options under it, e.g.\n"
            "[jshunter]\nfail_on = \"high\"")
    config = {}
    for key, value in document["jshunter"].items():
        if key not in CONFIG_KEYS:
            raise ValueError(
                f"config {path}: unknown key {key!r}; allowed keys: "
                f"{', '.join(sorted(CONFIG_KEYS))}")
        config[key] = _validate_value(key, CONFIG_KEYS[key][0], value,
                                      path)
    return config


def check_config_applies(config: dict, command: str, path: str) -> None:
    """Reject config keys that do not apply to ``command``.

    Strict on purpose: a key that would be silently ignored (say
    ``baseline`` while running ``scan-staged``, which has no baseline
    support) is a configuration mistake worth surfacing.
    """
    for key in sorted(config):
        if command not in CONFIG_KEYS[key][1]:
            raise ValueError(
                f"config {path}: {key} does not apply to the "
                f"'{command}' command; remove it or use a config "
                "file for this command")
