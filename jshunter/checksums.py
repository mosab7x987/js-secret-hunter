"""Checksum verification for token formats that document one.

Only GitHub's classic token format is verified: a 4-character prefix
(``ghp_``/``gho_``/``ghu_``/``ghs_``/``ghr_``) followed by 30 base62
characters of randomness and a 6-character base62 encoding of the CRC32
of those 30 characters (GitHub's documented 2021 token format). A match
means the value is shaped exactly like a token GitHub issued; a mismatch
means it almost certainly is not one (example, fixture or corrupted
copy), because a random 6-character suffix matches with probability
about 1 in 62**6.

Other vendors' formats (Stripe, npm, Slack, Google, fine-grained
``github_pat_`` tokens, ...) are deliberately *not* checksum-verified:
no algorithm is implemented for them here rather than guessing one.
Absence of a checksum verdict therefore says nothing about those
findings. Verification is advisory only - it adjusts confidence, it
never suppresses a finding.
"""
from __future__ import annotations

import binascii
import hmac

_BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_GITHUB_PREFIXES = ("ghp_", "gho_", "ghu_", "ghs_", "ghr_")
_PAYLOAD_LEN = 30
_CHECKSUM_LEN = 6


def _base62_encode(value: int) -> str:
    if value == 0:
        return _BASE62[0]
    digits = []
    while value:
        value, remainder = divmod(value, 62)
        digits.append(_BASE62[remainder])
    return "".join(reversed(digits))


def github_checksum_suffix(payload: str) -> str:
    """The 6-character base62 CRC32 suffix for a token payload.

    Exposed mainly so tests (and the offline demo) can mint
    checksum-valid *fake* tokens locally; it cannot create a real
    credential - GitHub only honours tokens it issued itself.
    """
    crc = binascii.crc32(payload.encode("ascii")) & 0xFFFFFFFF
    return _base62_encode(crc).rjust(_CHECKSUM_LEN, _BASE62[0])


def verify_github_token(secret: str) -> bool | None:
    """True/False if ``secret`` is a classic GitHub token shape whose
    checksum does/does not verify, or None if the checksum scheme does
    not apply (other prefix, or body not exactly 36 base62 characters).
    """
    if not secret.startswith(_GITHUB_PREFIXES):
        return None
    body = secret[4:]
    if len(body) != _PAYLOAD_LEN + _CHECKSUM_LEN:
        return None
    if any(char not in _BASE62 for char in body):
        return None
    expected = github_checksum_suffix(body[:_PAYLOAD_LEN])
    return hmac.compare_digest(body[_PAYLOAD_LEN:], expected)
