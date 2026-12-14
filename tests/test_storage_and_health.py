"""Tests for encrypted vault storage, health audit, key rotation, and TOTP."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from aegisvault.models import EntryCategory, SecurityProfile, VaultEntryCreate, VaultEntryUpdate
from aegisvault.storage import (
    VaultAuthenticationError,
    VaultLockedError,
    VaultManager,
    VaultRateLimitError,
)
from aegisvault.totp import generate_totp


def test_vault_lifecycle_ciphertext_and_crud(tmp_path: Path) -> None:
    vault_file = tmp_path / "test.aegis"
    vm = VaultManager(vault_file)
    vm.create_vault("Work Vault", "MasterSecret#2026!", profile=SecurityProfile.INTERACTIVE)

    entry = vm.add_entry(
        VaultEntryCreate(
            title="GitHub Production",
            username="eng@acme.io",
            password="UltraUnique$Password99",
            url="https://github.com",
            category=EntryCategory.DEVELOPER,
            tags=["Git", "Prod"],
        )
    )
    assert entry.tags == ["git", "prod"]

    # Ensure no plaintext secrets leak into the on-disk .aegis file
    disk_text = vault_file.read_text(encoding="utf-8")
    assert "UltraUnique$Password99" not in disk_text
    assert "eng@acme.io" not in disk_text
    assert "MasterSecret#2026!" not in disk_text

    # Rotate entry password and verify password history is recorded
    updated = vm.update_entry(entry.id, VaultEntryUpdate(password="RotatedEvenStronger!88"))
    assert updated.password == "RotatedEvenStronger!88"
    assert len(updated.password_history) == 1
    assert updated.password_history[0].password == "UltraUnique$Password99"

    # Rolling backup should exist after save
    assert (tmp_path / "test.aegis.bak").is_file()

    # Lock clears access
    vm.lock()
    assert not vm.is_unlocked()
    with pytest.raises(VaultLockedError):
        vm.list_entries()

    # Unlock restores decrypted entry
    vm.unlock_vault("MasterSecret#2026!")
    loaded = vm.get_entry(entry.id)
    assert loaded.password == "RotatedEvenStronger!88"


def test_wrong_password_and_rate_limit(tmp_path: Path) -> None:
    vm = VaultManager(tmp_path / "ratelimit.aegis")
    vm.create_vault("RL Vault", "CorrectHorse#99", profile=SecurityProfile.INTERACTIVE)
    vm.lock()

    for _ in range(3):
        with pytest.raises(VaultAuthenticationError):
            vm.unlock_vault("WrongPassword")

    with pytest.raises(VaultRateLimitError):
        vm.unlock_vault("CorrectHorse#99")


def test_master_password_and_vault_key_rotation(tmp_path: Path) -> None:
    vm = VaultManager(tmp_path / "rotate.aegis")
    vm.create_vault("Rotate Vault", "OldMasterPass!1", profile=SecurityProfile.INTERACTIVE)
    vm.add_entry(VaultEntryCreate(title="AWS Root", username="root", password="SecretAWS#9911"))

    vm.change_master_password(
        "OldMasterPass!1",
        "NewMasterPass!2",
        new_profile=SecurityProfile.INTERACTIVE,
    )
    vm.lock()

    with pytest.raises(VaultAuthenticationError):
        vm.unlock_vault("OldMasterPass!1")

    vm.unlock_vault("NewMasterPass!2")
    entries = vm.list_entries()
    assert len(entries) == 1
    assert entries[0].password == "SecretAWS#9911"


def test_health_audit_detects_reused_weak_and_stale_passwords(tmp_path: Path) -> None:
    vm = VaultManager(tmp_path / "health.aegis")
    vm.create_vault("Health Vault", "MasterPass!2026", profile=SecurityProfile.INTERACTIVE)

    vm.add_entry(VaultEntryCreate(title="Bank", username="u1", password="ReusedSamePassword!9"))
    vm.add_entry(VaultEntryCreate(title="Email", username="u2", password="ReusedSamePassword!9"))
    vm.add_entry(VaultEntryCreate(title="Legacy", username="u3", password="password123"))
    stale_entry = vm.add_entry(
        VaultEntryCreate(
            title="Old Portal",
            username="u4",
            password="V3ry$tr0ng&Un1qu3!Passw0rd",
            totp_secret="JBSWY3DPEHPK3PXP",
        )
    )

    # Backdate password_updated_at on stale_entry for test verification
    assert vm._payload is not None
    old_date = (datetime.now(timezone.utc) - timedelta(days=120)).isoformat()
    for e in vm._payload.entries:
        if e.id == stale_entry.id:
            e.password_updated_at = old_date

    report = vm.get_health_report()
    assert len(report.reused_groups) == 1
    assert report.reused_entries_count == 2
    assert set(report.reused_groups[0].entry_titles) == {"Bank", "Email"}
    assert len(report.weak_entries) >= 1
    assert any(w.title == "Legacy" for w in report.weak_entries)
    assert any(s.title == "Old Portal" and s.days_old >= 120 for s in report.stale_entries)
    assert report.totp_enabled_count == 1
    assert report.overall_score < 80


def test_totp_rfc_6238_vector_and_otpauth_uri() -> None:
    # RFC 6238 SHA1 test vector: secret = "12345678901234567890" -> Base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
    # At timestamp=59, expected 8-digit=94287082 -> 6-digit = 287082
    res = generate_totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", timestamp=59)
    assert res.code == "287082"
    assert res.remaining_seconds == 1

    uri_res = generate_totp(
        "otpauth://totp/GitHub:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
        timestamp=1_700_000_000,
    )
    assert len(uri_res.code) == 6
    assert uri_res.code.isdigit()
