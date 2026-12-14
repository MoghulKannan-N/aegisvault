"""Tests for CSPRNG password, passphrase, token, PIN generation and strength analysis."""

from __future__ import annotations

import uuid

import pytest

from aegisvault.generator import (
    AMBIGUOUS_CHARS,
    GeneratorConfigError,
    analyze_password_strength,
    load_wordlist,
    generate_passphrase,
    generate_password,
    generate_pin,
    generate_token,
)
from aegisvault.models import PassphraseOptions, PasswordOptions, PinOptions, TokenOptions


def test_password_generation_constraints() -> None:
    opts = PasswordOptions(
        length=24,
        uppercase=True,
        lowercase=True,
        digits=True,
        symbols=True,
        exclude_ambiguous=True,
        require_each_selected=True,
        avoid_repeating=True,
    )
    res = generate_password(opts)
    pw = res.value
    assert len(pw) == 24
    assert any(c.isupper() for c in pw)
    assert any(c.islower() for c in pw)
    assert any(c.isdigit() for c in pw)
    assert any(not c.isalnum() for c in pw)
    assert not any(c in AMBIGUOUS_CHARS for c in pw)
    assert res.analysis.entropy_bits > 100


def test_password_invalid_charset_raises() -> None:
    with pytest.raises(GeneratorConfigError):
        generate_password(
            PasswordOptions(
                length=12,
                uppercase=False,
                lowercase=False,
                digits=False,
                symbols=False,
            )
        )


def test_passphrase_generation_and_wordlist_uniqueness() -> None:
    words = load_wordlist()
    assert len(words) >= 1000
    assert len(words) == len(set(words))

    res = generate_passphrase(
        PassphraseOptions(
            word_count=6,
            separator="_",
            capitalize="title",
            include_number=True,
            include_symbol=True,
        )
    )
    parts = res.value.split("_")
    assert len(parts) == 6
    assert any(ch.isdigit() for ch in res.value)
    assert res.analysis.entropy_bits >= 65.0


def test_token_and_pin_generation() -> None:
    tok_hex = generate_token(TokenOptions(format="hex", byte_length=32))
    assert len(tok_hex.value) == 64

    tok_uuid = generate_token(TokenOptions(format="uuid"))
    parsed = uuid.UUID(tok_uuid.value)
    assert parsed.version == 4

    pin = generate_pin(PinOptions(length=8, avoid_repeating=True, avoid_sequential=True))
    assert len(pin.value) == 8
    assert pin.value.isdigit()
    for i in range(1, len(pin.value)):
        assert pin.value[i] != pin.value[i - 1]
        assert abs(int(pin.value[i]) - int(pin.value[i - 1])) != 1


def test_strength_analyzer_detects_weak_patterns() -> None:
    weak = analyze_password_strength("Password12345")
    assert weak.label in ("Critical", "Weak")
    assert len(weak.warnings) >= 1

    strong = analyze_password_strength("K9#mP2$vL8@qR5!xW4&zN7")
    assert strong.label in ("Strong", "Very Strong")
    assert strong.entropy_bits > 90
