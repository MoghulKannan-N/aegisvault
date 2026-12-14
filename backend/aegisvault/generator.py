"""Cryptographically secure password, passphrase, token, and PIN generator."""

from __future__ import annotations

import json
import math
import secrets
import uuid
from functools import lru_cache
from pathlib import Path

from aegisvault.models import (
    GeneratedSecret,
    GeneratorMode,
    PassphraseOptions,
    PasswordOptions,
    PinOptions,
    StrengthAnalysis,
    TokenOptions,
)

UPPERCASE = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
LOWERCASE = "abcdefghijklmnopqrstuvwxyz"
DIGITS = "0123456789"
AMBIGUOUS_CHARS = set("0Oo1lI|")
COMMON_WEAK_PATTERNS = (
    "password",
    "passw0rd",
    "qwerty",
    "admin",
    "welcome",
    "letmein",
    "123456",
    "12345",
    "abcdef",
    "iloveyou",
    "dragon",
    "monkey",
    "master",
    "login",
)


class GeneratorConfigError(ValueError):
    """Raised when generator options cannot produce a valid secret."""


@lru_cache(maxsize=1)
def load_wordlist() -> tuple[str, ...]:
    """Load and cache the curated Diceware passphrase wordlist."""
    wordlist_path = Path(__file__).with_name("wordlist.json")
    with wordlist_path.open("r", encoding="utf-8") as f:
        words = json.load(f)
    return tuple(words)


def _secure_shuffle(items: list[str]) -> list[str]:
    """Perform an unbiased Fisher-Yates shuffle using OS CSPRNG."""
    arr = list(items)
    for i in range(len(arr) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        arr[i], arr[j] = arr[j], arr[i]
    return arr


def _is_sequential_pair(a: str, b: str) -> bool:
    """Return True if two ASCII characters are consecutive ascending or descending."""
    if a.isalpha() and b.isalpha():
        return abs(ord(a.lower()) - ord(b.lower())) == 1
    if a.isdigit() and b.isdigit():
        return abs(ord(a) - ord(b)) == 1
    return False


def _pick_constrained_char(
    pool: str,
    prev_char: str | None,
    avoid_repeating: bool,
    avoid_sequential: bool,
) -> str:
    """Pick a random character from pool respecting adjacency constraints."""
    candidates = [
        ch
        for ch in pool
        if (not avoid_repeating or prev_char is None or ch != prev_char)
        and (not avoid_sequential or prev_char is None or not _is_sequential_pair(prev_char, ch))
    ]
    if not candidates:
        candidates = list(pool)
    return secrets.choice(candidates)


def _format_duration(seconds: float) -> str:
    """Format crack-time duration in human-readable units."""
    if seconds < 1:
        return "Instant (< 1 second)"
    if seconds < 60:
        return f"{int(seconds)} seconds"
    minutes = seconds / 60
    if minutes < 60:
        return f"{int(minutes)} minutes"
    hours = minutes / 60
    if hours < 24:
        return f"{int(hours)} hours"
    days = hours / 24
    if days < 365:
        return f"{int(days)} days"
    years = days / 365.25
    if years < 1_000:
        return f"{years:.1f} years"
    if years < 1_000_000:
        return f"{years / 1_000:.1f} thousand years"
    if years < 1_000_000_000:
        return f"{years / 1_000_000:.1f} million years"
    if years < 1_000_000_000_000:
        return f"{years / 1_000_000_000:.1f} billion years"
    return "Trillions+ of years"


def _detect_sequential_runs(value: str) -> int:
    """Count occurrences of 3+ consecutive ascending/descending alphanumeric characters."""
    if len(value) < 3:
        return 0
    runs = 0
    streak = 1
    prev_diff: int | None = None
    for i in range(1, len(value)):
        a, b = value[i - 1], value[i]
        is_pair = (a.isalpha() and b.isalpha()) or (a.isdigit() and b.isdigit())
        diff = ord(b.lower()) - ord(a.lower()) if is_pair else None
        if diff in (1, -1) and diff == prev_diff:
            streak += 1
            if streak == 3:
                runs += 1
        elif diff in (1, -1):
            streak = 2
            prev_diff = diff
        else:
            streak = 1
            prev_diff = None
    return runs


def analyze_password_strength(
    secret: str,
    override_entropy_bits: float | None = None,
) -> StrengthAnalysis:
    """Analyze entropy, character classes, predictable patterns, and crack times."""
    length = len(secret)
    if length == 0:
        return StrengthAnalysis(
            entropy_bits=0.0,
            pool_size=0,
            length=0,
            score=0,
            label="Critical",
            crack_time_offline_fast="Instant (< 1 second)",
            crack_time_argon2id="Instant (< 1 second)",
            warnings=["Password is empty."],
            charset_breakdown={"uppercase": 0, "lowercase": 0, "digits": 0, "symbols": 0},
        )

    upper_count = sum(1 for c in secret if c.isupper())
    lower_count = sum(1 for c in secret if c.islower())
    digit_count = sum(1 for c in secret if c.isdigit())
    symbol_count = sum(1 for c in secret if not c.isalnum())

    pool_size = 0
    if upper_count > 0:
        pool_size += 26
    if lower_count > 0:
        pool_size += 26
    if digit_count > 0:
        pool_size += 10
    if symbol_count > 0:
        pool_size += 32

    pool_size = max(pool_size, 10)

    if override_entropy_bits is not None:
        raw_entropy = override_entropy_bits
    else:
        raw_entropy = length * math.log2(pool_size)

    warnings: list[str] = []
    penalty = 0.0

    lowered = secret.lower()
    for pat in COMMON_WEAK_PATTERNS:
        if pat in lowered:
            warnings.append(f"Contains common predictable substring ('{pat}').")
            penalty += 22.0
            break

    seq_runs = _detect_sequential_runs(secret)
    if seq_runs > 0:
        warnings.append("Contains sequential character runs (e.g., 'abc' or '123').")
        penalty += 10.0 * seq_runs

    # Check excessive repetition
    unique_ratio = len(set(secret)) / length
    if length >= 6 and unique_ratio < 0.45:
        warnings.append("High character repetition reduces effective entropy.")
        penalty += 18.0

    if length < 12 and override_entropy_bits is None:
        warnings.append("Shorter than recommended 12-character minimum.")

    effective_entropy = max(1.0, raw_entropy - penalty)

    # Crack time estimates (average is 50% of keyspace = 2^(H-1))
    avg_guesses = 2 ** min(effective_entropy - 1.0, 256.0)
    fast_seconds = avg_guesses / 1e11  # 100 billion guesses/sec (GPU cluster, raw SHA)
    argon2_seconds = avg_guesses / 1e4  # 10,000 guesses/sec (Argon2id hardened)

    score = int(min(100, max(0, round((effective_entropy / 100.0) * 100))))
    if effective_entropy < 36:
        label = "Critical"
    elif effective_entropy < 55:
        label = "Weak"
    elif effective_entropy < 75:
        label = "Fair"
    elif effective_entropy < 95:
        label = "Strong"
    else:
        label = "Very Strong"

    return StrengthAnalysis(
        entropy_bits=round(effective_entropy, 1),
        pool_size=pool_size,
        length=length,
        score=score,
        label=label,
        crack_time_offline_fast=_format_duration(fast_seconds),
        crack_time_argon2id=_format_duration(argon2_seconds),
        warnings=warnings,
        charset_breakdown={
            "uppercase": upper_count,
            "lowercase": lower_count,
            "digits": digit_count,
            "symbols": symbol_count,
        },
    )


def generate_password(options: PasswordOptions | None = None) -> GeneratedSecret:
    """Generate a cryptographically random password according to user constraints."""
    opts = options or PasswordOptions()

    pools: list[str] = []
    if opts.uppercase:
        pools.append(UPPERCASE)
    if opts.lowercase:
        pools.append(LOWERCASE)
    if opts.digits:
        pools.append(DIGITS)
    if opts.symbols:
        sym = opts.custom_symbols.strip() or "!@#$%^&*()-_=+[]{}:;,.?"
        # Deduplicate while preserving order
        sym_unique = "".join(dict.fromkeys(ch for ch in sym if not ch.isspace()))
        if sym_unique:
            pools.append(sym_unique)

    if opts.exclude_ambiguous:
        pools = ["".join(ch for ch in p if ch not in AMBIGUOUS_CHARS) for p in pools]
        pools = [p for p in pools if len(p) > 0]

    if not pools:
        raise GeneratorConfigError("At least one character class must be enabled and non-empty.")

    combined_pool = "".join(dict.fromkeys("".join(pools)))
    if opts.require_each_selected and opts.length < len(pools):
        raise GeneratorConfigError(
            f"Password length ({opts.length}) must be >= number of selected character classes ({len(pools)})."
        )

    chars: list[str] = []
    if opts.require_each_selected:
        for pool in pools:
            chars.append(secrets.choice(pool))

    while len(chars) < opts.length:
        prev = chars[-1] if chars else None
        chars.append(
            _pick_constrained_char(
                combined_pool,
                prev,
                avoid_repeating=opts.avoid_repeating,
                avoid_sequential=opts.avoid_sequential,
            )
        )

    shuffled = _secure_shuffle(chars)

    # Best-effort post-shuffle pass if adjacency rules requested
    if opts.avoid_repeating or opts.avoid_sequential:
        for _ in range(12):
            has_violation = any(
                (opts.avoid_repeating and shuffled[i] == shuffled[i - 1])
                or (opts.avoid_sequential and _is_sequential_pair(shuffled[i - 1], shuffled[i]))
                for i in range(1, len(shuffled))
            )
            if not has_violation:
                break
            shuffled = _secure_shuffle(shuffled)

    value = "".join(shuffled)
    exact_entropy = opts.length * math.log2(len(combined_pool))
    analysis = analyze_password_strength(value, override_entropy_bits=exact_entropy)
    return GeneratedSecret(value=value, mode=GeneratorMode.PASSWORD, analysis=analysis)


def generate_passphrase(options: PassphraseOptions | None = None) -> GeneratedSecret:
    """Generate a Diceware-style memorable passphrase using OS CSPRNG."""
    opts = options or PassphraseOptions()
    wordlist = load_wordlist()
    words = [secrets.choice(wordlist) for _ in range(opts.word_count)]

    formatted: list[str] = []
    for word in words:
        if opts.capitalize == "title":
            formatted.append(word.capitalize())
        elif opts.capitalize == "upper":
            formatted.append(word.upper())
        elif opts.capitalize == "random":
            formatted.append(word.capitalize() if secrets.randbelow(2) == 1 else word.lower())
        else:
            formatted.append(word.lower())

    extra_entropy = 0.0
    if opts.capitalize == "random":
        extra_entropy += opts.word_count * 1.0

    if opts.include_number:
        idx = secrets.randbelow(len(formatted))
        digit = str(secrets.randbelow(10))
        formatted[idx] = f"{formatted[idx]}{digit}"
        extra_entropy += math.log2(10 * len(formatted))

    if opts.include_symbol:
        symbols = "!@#$%^&*+-=?"
        idx = secrets.randbelow(len(formatted))
        sym = secrets.choice(symbols)
        formatted[idx] = f"{formatted[idx]}{sym}"
        extra_entropy += math.log2(len(symbols) * len(formatted))

    value = opts.separator.join(formatted)
    entropy = opts.word_count * math.log2(len(wordlist)) + extra_entropy
    analysis = analyze_password_strength(value, override_entropy_bits=entropy)
    return GeneratedSecret(value=value, mode=GeneratorMode.PASSPHRASE, analysis=analysis)


def generate_token(options: TokenOptions | None = None) -> GeneratedSecret:
    """Generate a high-entropy developer API token, secret key, or UUIDv4."""
    opts = options or TokenOptions()
    if opts.format == "hex":
        value = secrets.token_hex(opts.byte_length)
        entropy = opts.byte_length * 8.0
    elif opts.format == "uuid":
        value = str(uuid.uuid4())
        entropy = 122.0
    else:
        value = secrets.token_urlsafe(opts.byte_length)
        entropy = opts.byte_length * 8.0

    analysis = analyze_password_strength(value, override_entropy_bits=entropy)
    return GeneratedSecret(value=value, mode=GeneratorMode.TOKEN, analysis=analysis)


def generate_pin(options: PinOptions | None = None) -> GeneratedSecret:
    """Generate a cryptographically random numeric PIN."""
    opts = options or PinOptions()
    digits: list[str] = []
    for _ in range(opts.length):
        prev = digits[-1] if digits else None
        digits.append(
            _pick_constrained_char(
                DIGITS,
                prev,
                avoid_repeating=opts.avoid_repeating,
                avoid_sequential=opts.avoid_sequential,
            )
        )
    value = "".join(digits)
    entropy = opts.length * math.log2(10)
    analysis = analyze_password_strength(value, override_entropy_bits=entropy)
    return GeneratedSecret(value=value, mode=GeneratorMode.PIN, analysis=analysis)
