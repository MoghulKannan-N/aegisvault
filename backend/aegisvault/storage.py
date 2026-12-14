"""Encrypted local vault lifecycle, atomic persistence, and session management."""

from __future__ import annotations

import os
import secrets
import shutil
import threading
import time
from pathlib import Path
from uuid import uuid4

from aegisvault.crypto import (
    VaultCryptoError,
    aes_gcm_decrypt,
    aes_gcm_encrypt,
    build_kdf_params,
    compute_auth_verifier,
    derive_master_key,
    expand_subkeys,
    generate_vault_key,
    verify_auth_verifier,
    zeroize,
)
from aegisvault.health import audit_vault_health
from aegisvault.models import (
    PasswordHistoryItem,
    SecurityProfile,
    VaultEntry,
    VaultEntryCreate,
    VaultEntryUpdate,
    VaultEnvelope,
    VaultHealthReport,
    VaultPayload,
    VaultSettings,
    utc_now_iso,
)

DEFAULT_VAULT_PATH = Path.home() / ".aegisvault" / "default.aegis"


class VaultError(Exception):
    """Base exception for vault lifecycle operations."""


class VaultAlreadyExistsError(VaultError):
    """Raised when attempting to initialize a vault over an existing file."""


class VaultNotFoundError(VaultError):
    """Raised when the specified vault file does not exist."""


class VaultLockedError(VaultError):
    """Raised when accessing vault data while the session is locked."""


class VaultAuthenticationError(VaultError):
    """Raised when the supplied master password fails verification."""


class VaultRateLimitError(VaultError):
    """Raised when repeated failed unlock attempts trigger exponential cooldown."""

    def __init__(self, retry_after_seconds: float) -> None:
        self.retry_after_seconds = retry_after_seconds
        super().__init__(
            f"Too many failed unlock attempts. Try again in {retry_after_seconds:.1f}s."
        )


class EntryNotFoundError(VaultError):
    """Raised when a requested vault entry ID does not exist."""


class VaultManager:
    """Thread-safe local encrypted vault controller."""

    def __init__(self, vault_path: str | Path | None = None) -> None:
        self._lock = threading.RLock()
        self._vault_path = Path(vault_path) if vault_path else DEFAULT_VAULT_PATH
        self._envelope: VaultEnvelope | None = None
        self._payload: VaultPayload | None = None
        self._vault_key: bytearray | None = None
        self._session_token: str | None = None
        self._last_activity_mono: float = 0.0
        self._failed_attempts: int = 0
        self._lockout_until_mono: float = 0.0

    @property
    def vault_path(self) -> Path:
        return self._vault_path

    def set_vault_path(self, path: str | Path) -> None:
        """Switch target vault path and lock any active session."""
        with self._lock:
            self.lock()
            self._vault_path = Path(path)

    def exists(self) -> bool:
        """Return True if the configured vault file exists on disk."""
        return self._vault_path.is_file()

    def is_unlocked(self) -> bool:
        """Return True if the vault is currently unlocked and within idle timeout."""
        with self._lock:
            if self._payload is None or self._vault_key is None or self._envelope is None:
                return False
            timeout_sec = self._payload.settings.auto_lock_minutes * 60
            if time.monotonic() - self._last_activity_mono > timeout_sec:
                self.lock()
                return False
            return True

    def session_token(self) -> str | None:
        """Return the active ephemeral session token if unlocked."""
        with self._lock:
            if not self.is_unlocked():
                return None
            return self._session_token

    def verify_session_token(self, token: str | None) -> bool:
        """Validate an API bearer token against the active unlocked session."""
        with self._lock:
            if not self.is_unlocked() or not token or not self._session_token:
                return False
            import hmac

            return hmac.compare_digest(token, self._session_token)

    def _touch_activity(self) -> None:
        self._last_activity_mono = time.monotonic()

    def _require_unlocked(self) -> tuple[VaultEnvelope, VaultPayload, bytearray]:
        if not self.is_unlocked():
            raise VaultLockedError("Vault is locked. Unlock with your master password first.")
        self._touch_activity()
        assert self._envelope is not None
        assert self._payload is not None
        assert self._vault_key is not None
        return self._envelope, self._payload, self._vault_key

    def _atomic_write_envelope(self, envelope: VaultEnvelope) -> None:
        """Atomically persist the encrypted vault envelope with rolling backup."""
        self._vault_path.parent.mkdir(parents=True, exist_ok=True)
        serialized = envelope.model_dump_json(indent=2)

        if self._vault_path.exists():
            backup_path = self._vault_path.with_suffix(self._vault_path.suffix + ".bak")
            try:
                shutil.copy2(self._vault_path, backup_path)
            except OSError:
                pass

        tmp_path = self._vault_path.with_name(f".{self._vault_path.name}.{secrets.token_hex(6)}.tmp")
        try:
            with tmp_path.open("w", encoding="utf-8") as f:
                f.write(serialized)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, self._vault_path)
            try:
                os.chmod(self._vault_path, 0o600)
            except OSError:
                pass
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise

    def _read_envelope_from_disk(self) -> VaultEnvelope:
        if not self._vault_path.is_file():
            raise VaultNotFoundError(f"Vault file not found at '{self._vault_path}'.")
        try:
            raw = self._vault_path.read_text(encoding="utf-8")
            return VaultEnvelope.model_validate_json(raw)
        except Exception as exc:
            raise VaultError(f"Corrupted or unreadable vault file: {exc}") from exc

    def _persist_locked_payload(
        self,
        envelope: VaultEnvelope,
        payload: VaultPayload,
        vault_key: bytearray,
    ) -> VaultEnvelope:
        now = utc_now_iso()
        encrypted_payload = aes_gcm_encrypt(
            vault_key,
            payload.model_dump_json().encode("utf-8"),
            aad=f"payload:{envelope.vault_id}:v{envelope.format_version}",
        )
        updated_envelope = envelope.model_copy(
            update={
                "vault_name": payload.vault_name,
                "updated_at": now,
                "encrypted_payload": encrypted_payload,
            }
        )
        self._atomic_write_envelope(updated_envelope)
        self._envelope = updated_envelope
        return updated_envelope

    def create_vault(
        self,
        vault_name: str,
        master_password: str,
        profile: SecurityProfile = SecurityProfile.STANDARD,
        overwrite: bool = False,
    ) -> VaultPayload:
        """Create a brand new encrypted local vault and unlock it."""
        with self._lock:
            if self._vault_path.exists() and not overwrite:
                raise VaultAlreadyExistsError(
                    f"Vault already exists at '{self._vault_path}'."
                )
            if len(master_password) < 8:
                raise VaultError("Master password must be at least 8 characters long.")

            vault_id = str(uuid4())
            now = utc_now_iso()
            kdf = build_kdf_params(profile)

            master_key = derive_master_key(master_password, kdf)
            kek, auth_key = expand_subkeys(master_key, vault_id)
            vault_key = generate_vault_key()

            try:
                auth_verifier = compute_auth_verifier(auth_key, vault_id)
                wrapped_vk = aes_gcm_encrypt(
                    kek,
                    bytes(vault_key),
                    aad=f"wrap-vk:{vault_id}:v1",
                )
                payload = VaultPayload(
                    vault_id=vault_id,
                    vault_name=vault_name.strip() or "Personal Vault",
                    settings=VaultSettings(),
                    entries=[],
                )
                encrypted_payload = aes_gcm_encrypt(
                    vault_key,
                    payload.model_dump_json().encode("utf-8"),
                    aad=f"payload:{vault_id}:v1",
                )
                envelope = VaultEnvelope(
                    format_version=1,
                    vault_id=vault_id,
                    vault_name=payload.vault_name,
                    created_at=now,
                    updated_at=now,
                    kdf=kdf,
                    auth_verifier_hmac_b64=auth_verifier,
                    wrapped_vault_key=wrapped_vk,
                    encrypted_payload=encrypted_payload,
                )
                self._atomic_write_envelope(envelope)
            finally:
                zeroize(master_key)
                zeroize(kek)
                zeroize(auth_key)

            self.lock()
            self._envelope = envelope
            self._payload = payload
            self._vault_key = vault_key
            self._session_token = secrets.token_urlsafe(32)
            self._failed_attempts = 0
            self._lockout_until_mono = 0.0
            self._touch_activity()
            return payload

    def unlock_vault(self, master_password: str) -> VaultPayload:
        """Verify master password, unwrap the Vault Key, and decrypt the vault into memory."""
        with self._lock:
            now_mono = time.monotonic()
            if now_mono < self._lockout_until_mono:
                raise VaultRateLimitError(self._lockout_until_mono - now_mono)

            envelope = self._read_envelope_from_disk()
            master_key: bytearray | None = None
            kek: bytearray | None = None
            auth_key: bytearray | None = None
            vault_key: bytearray | None = None

            try:
                master_key = derive_master_key(master_password, envelope.kdf)
                kek, auth_key = expand_subkeys(master_key, envelope.vault_id)

                if not verify_auth_verifier(
                    auth_key, envelope.vault_id, envelope.auth_verifier_hmac_b64
                ):
                    self._record_failed_attempt()
                    raise VaultAuthenticationError("Incorrect master password.")

                vk_bytes = aes_gcm_decrypt(
                    kek,
                    envelope.wrapped_vault_key,
                    expected_aad=f"wrap-vk:{envelope.vault_id}:v{envelope.format_version}",
                )
                vault_key = bytearray(vk_bytes)

                payload_bytes = aes_gcm_decrypt(
                    vault_key,
                    envelope.encrypted_payload,
                    expected_aad=f"payload:{envelope.vault_id}:v{envelope.format_version}",
                )
                payload = VaultPayload.model_validate_json(payload_bytes.decode("utf-8"))
            except VaultCryptoError as exc:
                self._record_failed_attempt()
                raise VaultAuthenticationError(
                    "Incorrect master password or tampered vault."
                ) from exc
            finally:
                zeroize(master_key)
                zeroize(kek)
                zeroize(auth_key)

            self.lock()
            self._envelope = envelope
            self._payload = payload
            self._vault_key = vault_key
            self._session_token = secrets.token_urlsafe(32)
            self._failed_attempts = 0
            self._lockout_until_mono = 0.0
            self._touch_activity()
            return payload

    def _record_failed_attempt(self) -> None:
        self._failed_attempts += 1
        if self._failed_attempts >= 3:
            cooldown = min(30.0, float(2 ** (self._failed_attempts - 2)))
            self._lockout_until_mono = time.monotonic() + cooldown

    def lock(self) -> None:
        """Zeroize in-memory keys and clear decrypted vault payload."""
        with self._lock:
            zeroize(self._vault_key)
            self._vault_key = None
            self._payload = None
            self._envelope = None
            self._session_token = None
            self._last_activity_mono = 0.0

    def get_status(self) -> dict[str, object]:
        """Return non-sensitive vault status and cryptographic metadata."""
        with self._lock:
            unlocked = self.is_unlocked()
            envelope: VaultEnvelope | None = self._envelope
            if envelope is None and self.exists():
                try:
                    envelope = self._read_envelope_from_disk()
                except VaultError:
                    envelope = None

            meta: dict[str, object] = {
                "vault_path": str(self._vault_path),
                "exists": self.exists(),
                "unlocked": unlocked,
                "failed_attempts": self._failed_attempts,
                "cooldown_remaining_seconds": max(
                    0.0, round(self._lockout_until_mono - time.monotonic(), 1)
                ),
            }
            if envelope is not None:
                meta.update(
                    {
                        "vault_id": envelope.vault_id,
                        "vault_name": envelope.vault_name,
                        "format_version": envelope.format_version,
                        "created_at": envelope.created_at,
                        "updated_at": envelope.updated_at,
                        "cipher": "AES-256-GCM",
                        "key_hierarchy": "Argon2id -> HKDF-SHA256 -> AES-256-GCM Key Wrap",
                        "kdf": {
                            "algorithm": envelope.kdf.algorithm,
                            "memory_cost_kib": envelope.kdf.memory_cost_kib,
                            "time_cost": envelope.kdf.time_cost,
                            "parallelism": envelope.kdf.parallelism,
                            "hash_len": envelope.kdf.hash_len,
                        },
                    }
                )
            if unlocked and self._payload is not None:
                timeout_sec = self._payload.settings.auto_lock_minutes * 60
                elapsed = time.monotonic() - self._last_activity_mono
                meta["entry_count"] = len(self._payload.entries)
                meta["settings"] = self._payload.settings.model_dump()
                meta["auto_lock_remaining_seconds"] = max(0, int(timeout_sec - elapsed))
            return meta

    def list_entries(self) -> list[VaultEntry]:
        with self._lock:
            _, payload, _ = self._require_unlocked()
            return list(payload.entries)

    def get_entry(self, entry_id: str) -> VaultEntry:
        with self._lock:
            _, payload, _ = self._require_unlocked()
            for entry in payload.entries:
                if entry.id == entry_id:
                    return entry
            raise EntryNotFoundError(f"Entry '{entry_id}' not found.")

    def add_entry(self, data: VaultEntryCreate) -> VaultEntry:
        with self._lock:
            envelope, payload, vault_key = self._require_unlocked()
            now = utc_now_iso()
            entry = VaultEntry(
                id=str(uuid4()),
                title=data.title.strip(),
                username=data.username.strip(),
                password=data.password,
                url=data.url.strip(),
                category=data.category,
                tags=data.tags,
                notes=data.notes,
                totp_secret=data.totp_secret.strip(),
                favorite=data.favorite,
                custom_fields=data.custom_fields,
                password_history=[],
                created_at=now,
                updated_at=now,
                password_updated_at=now,
            )
            payload.entries.append(entry)
            self._persist_locked_payload(envelope, payload, vault_key)
            return entry

    def update_entry(self, entry_id: str, patch: VaultEntryUpdate) -> VaultEntry:
        with self._lock:
            envelope, payload, vault_key = self._require_unlocked()
            target_idx: int | None = None
            for idx, item in enumerate(payload.entries):
                if item.id == entry_id:
                    target_idx = idx
                    break
            if target_idx is None:
                raise EntryNotFoundError(f"Entry '{entry_id}' not found.")

            current = payload.entries[target_idx]
            now = utc_now_iso()
            update_data = patch.model_dump(exclude_unset=True)

            history = list(current.password_history)
            password_updated_at = current.password_updated_at
            if "password" in update_data and update_data["password"] != current.password:
                if current.password:
                    history.insert(
                        0,
                        PasswordHistoryItem(
                            password=current.password,
                            changed_at=current.password_updated_at,
                        ),
                    )
                    history = history[:15]
                password_updated_at = now

            if "title" in update_data and update_data["title"] is not None:
                update_data["title"] = update_data["title"].strip()
            if "username" in update_data and update_data["username"] is not None:
                update_data["username"] = update_data["username"].strip()
            if "url" in update_data and update_data["url"] is not None:
                update_data["url"] = update_data["url"].strip()
            if "totp_secret" in update_data and update_data["totp_secret"] is not None:
                update_data["totp_secret"] = update_data["totp_secret"].strip()
            if "tags" in update_data and update_data["tags"] is not None:
                seen: set[str] = set()
                cleaned_tags: list[str] = []
                for t in update_data["tags"]:
                    norm = t.strip().lower()
                    if norm and norm not in seen:
                        seen.add(norm)
                        cleaned_tags.append(norm[:32])
                update_data["tags"] = cleaned_tags

            update_data["updated_at"] = now
            update_data["password_updated_at"] = password_updated_at
            update_data["password_history"] = history

            updated = current.model_copy(update=update_data)
            payload.entries[target_idx] = updated
            self._persist_locked_payload(envelope, payload, vault_key)
            return updated

    def delete_entry(self, entry_id: str) -> None:
        with self._lock:
            envelope, payload, vault_key = self._require_unlocked()
            original_len = len(payload.entries)
            payload.entries = [e for e in payload.entries if e.id != entry_id]
            if len(payload.entries) == original_len:
                raise EntryNotFoundError(f"Entry '{entry_id}' not found.")
            self._persist_locked_payload(envelope, payload, vault_key)

    def update_settings(self, settings: VaultSettings, vault_name: str | None = None) -> VaultSettings:
        with self._lock:
            envelope, payload, vault_key = self._require_unlocked()
            payload.settings = settings
            if vault_name is not None and vault_name.strip():
                payload.vault_name = vault_name.strip()
            self._persist_locked_payload(envelope, payload, vault_key)
            return payload.settings

    def get_health_report(self) -> VaultHealthReport:
        with self._lock:
            _, payload, vault_key = self._require_unlocked()
            return audit_vault_health(payload, vault_key)

    def change_master_password(
        self,
        current_password: str,
        new_password: str,
        new_profile: SecurityProfile | None = None,
    ) -> None:
        """Verify current password, rotate the 256-bit Vault Key, and re-encrypt the vault."""
        with self._lock:
            envelope, payload, old_vault_key = self._require_unlocked()
            if len(new_password) < 8:
                raise VaultError("New master password must be at least 8 characters long.")

            # Verify current password explicitly against stored verifier
            cur_mk = derive_master_key(current_password, envelope.kdf)
            _, cur_auth = expand_subkeys(cur_mk, envelope.vault_id)
            try:
                if not verify_auth_verifier(
                    cur_auth, envelope.vault_id, envelope.auth_verifier_hmac_b64
                ):
                    raise VaultAuthenticationError("Current master password is incorrect.")
            finally:
                zeroize(cur_mk)
                zeroize(cur_auth)

            # Determine KDF parameters (preserve or upgrade profile)
            if new_profile is not None:
                new_kdf = build_kdf_params(new_profile)
            else:
                new_kdf = envelope.kdf.model_copy(
                    update={"salt_b64": build_kdf_params(SecurityProfile.STANDARD).salt_b64}
                )

            new_mk = derive_master_key(new_password, new_kdf)
            new_kek, new_auth = expand_subkeys(new_mk, envelope.vault_id)
            new_vault_key = generate_vault_key()

            try:
                new_verifier = compute_auth_verifier(new_auth, envelope.vault_id)
                wrapped_vk = aes_gcm_encrypt(
                    new_kek,
                    bytes(new_vault_key),
                    aad=f"wrap-vk:{envelope.vault_id}:v{envelope.format_version}",
                )
                encrypted_payload = aes_gcm_encrypt(
                    new_vault_key,
                    payload.model_dump_json().encode("utf-8"),
                    aad=f"payload:{envelope.vault_id}:v{envelope.format_version}",
                )
                updated_env = envelope.model_copy(
                    update={
                        "updated_at": utc_now_iso(),
                        "kdf": new_kdf,
                        "auth_verifier_hmac_b64": new_verifier,
                        "wrapped_vault_key": wrapped_vk,
                        "encrypted_payload": encrypted_payload,
                    }
                )
                self._atomic_write_envelope(updated_env)
            finally:
                zeroize(new_mk)
                zeroize(new_kek)
                zeroize(new_auth)

            zeroize(old_vault_key)
            self._envelope = updated_env
            self._vault_key = new_vault_key

    def export_encrypted_vault_json(self) -> str:
        """Return the authenticated, encrypted .aegis vault envelope JSON."""
        with self._lock:
            envelope, _, _ = self._require_unlocked()
            return envelope.model_dump_json(indent=2)

    def import_entries(self, entries: list[VaultEntryCreate]) -> int:
        """Bulk-import entries into the unlocked vault and persist atomically."""
        with self._lock:
            envelope, payload, vault_key = self._require_unlocked()
            now = utc_now_iso()
            added = 0
            for data in entries:
                entry = VaultEntry(
                    id=str(uuid4()),
                    title=data.title.strip(),
                    username=data.username.strip(),
                    password=data.password,
                    url=data.url.strip(),
                    category=data.category,
                    tags=data.tags,
                    notes=data.notes,
                    totp_secret=data.totp_secret.strip(),
                    favorite=data.favorite,
                    custom_fields=data.custom_fields,
                    password_history=[],
                    created_at=now,
                    updated_at=now,
                    password_updated_at=now,
                )
                payload.entries.append(entry)
                added += 1
            if added > 0:
                self._persist_locked_payload(envelope, payload, vault_key)
            return added
