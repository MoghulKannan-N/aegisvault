"""RFC 6238 / RFC 4226 TOTP 2FA code generator."""

from __future__ import annotations

import base64
import hmac
import struct
import time
from hashlib import sha1
from urllib.parse import parse_qs, urlparse

from aegisvault.models import TotpCodeResponse


class InvalidTotpSecretError(ValueError):
    """Raised when a TOTP secret or otpauth URI cannot be decoded."""


def _normalize_totp_secret(raw_secret: str) -> str:
    """Extract and normalize a Base32 TOTP secret from raw input or an otpauth:// URI."""
    cleaned = raw_secret.strip()
    if not cleaned:
        raise InvalidTotpSecretError("TOTP secret is empty.")

    if cleaned.lower().startswith("otpauth://"):
        parsed = urlparse(cleaned)
        qs = parse_qs(parsed.query)
        secret_vals = qs.get("secret")
        if not secret_vals or not secret_vals[0].strip():
            raise InvalidTotpSecretError("otpauth URI does not contain a 'secret' parameter.")
        cleaned = secret_vals[0]

    normalized = "".join(cleaned.split()).upper()
    # Pad Base32 to a multiple of 8 characters
    padding = (-len(normalized)) % 8
    return normalized + ("=" * padding)


def generate_totp(raw_secret: str, timestamp: float | None = None, period: int = 30) -> TotpCodeResponse:
    """Compute a 6-digit RFC 6238 TOTP code and remaining seconds in the current window."""
    normalized = _normalize_totp_secret(raw_secret)
    try:
        key = base64.b32decode(normalized, casefold=True)
    except Exception as exc:
        raise InvalidTotpSecretError("Invalid Base32 TOTP secret.") from exc

    now = time.time() if timestamp is None else timestamp
    counter = int(now // period)
    remaining = period - (int(now) % period)

    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, sha1).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    otp = binary % 1_000_000
    return TotpCodeResponse(
        code=f"{otp:06d}",
        period_seconds=period,
        remaining_seconds=remaining,
    )
