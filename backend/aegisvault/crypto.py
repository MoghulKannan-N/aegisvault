"""Cryptographic primitives and key hierarchy for AegisVault.

Key Hierarchy (v1):
    Master Password + 256-bit Salt
        --[Argon2id (RFC 9106)]--> 256-bit Master Key (MK)
        --[HKDF-SHA256 + domain separation]-->
            1. 256-bit Key Encryption Key (KEK) -> wraps 256-bit Vault Key (VK) via AES-256-GCM
            2. 256-bit Auth Key (AK)           -> HMAC-SHA256 verifier for constant-time auth check
    Vault Key (VK)
        --[AES-256-GCM + AAD]--> Encrypted Vault Payload
"""

from __future__ import annotations

import base64
import hmac
import secrets
from hashlib import sha256

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from aegisvault.models import KdfParams, SecurityProfile, WrappedKeyEnvelope

PROFILE_PARAMETERS: dict[SecurityProfile, tuple[int, int, int]] = {
    # (memory_cost_kib, time_cost, parallelism)
    SecurityProfile.INTERACTIVE: (16384, 2, 2),
    SecurityProfile.STANDARD: (65536, 3, 4),
    SecurityProfile.HIGH: (131072, 4, 4),
}


class VaultCryptoError(Exception):
    """Raised when key derivation, authentication, or AEAD verification fails."""


def b64_encode(data: bytes | bytearray) -> str:
    """Encode raw bytes into URL-safe/standard base64 ASCII string."""
    return base64.b64encode(bytes(data)).decode("ascii")


def b64_decode(encoded: str) -> bytes:
    """Decode base64 ASCII string into raw bytes."""
    try:
        return base64.b64decode(encoded.encode("ascii"), validate=True)
    except Exception as exc:
        raise VaultCryptoError("Malformed base64 cryptographic material.") from exc


def zeroize(buffer: bytearray | None) -> None:
    """Best-effort in-place zeroization of mutable secret byte buffers."""
    if buffer is None:
        return
    for idx in range(len(buffer)):
        buffer[idx] = 0


def build_kdf_params(profile: SecurityProfile = SecurityProfile.STANDARD) -> KdfParams:
    """Generate fresh Argon2id parameters with a 256-bit CSPRNG salt."""
    memory_cost_kib, time_cost, parallelism = PROFILE_PARAMETERS[profile]
    salt = secrets.token_bytes(32)
    return KdfParams(
        algorithm="argon2id",
        salt_b64=b64_encode(salt),
        memory_cost_kib=memory_cost_kib,
        time_cost=time_cost,
        parallelism=parallelism,
        hash_len=32,
    )


def derive_master_key(master_password: str, kdf: KdfParams) -> bytearray:
    """Derive a 256-bit Master Key from the master password using Argon2id."""
    if not master_password:
        raise VaultCryptoError("Master password cannot be empty.")
    salt = b64_decode(kdf.salt_b64)
    if len(salt) < 16:
        raise VaultCryptoError("Invalid KDF salt length.")

    raw = hash_secret_raw(
        secret=master_password.encode("utf-8"),
        salt=salt,
        time_cost=kdf.time_cost,
        memory_cost=kdf.memory_cost_kib,
        parallelism=kdf.parallelism,
        hash_len=kdf.hash_len,
        type=Type.ID,
    )
    return bytearray(raw)


def expand_subkeys(master_key: bytes | bytearray, vault_id: str) -> tuple[bytearray, bytearray]:
    """Derive domain-separated KEK and Auth Key from the Master Key using HKDF-SHA256."""
    salt = vault_id.encode("utf-8")
    mk_bytes = bytes(master_key)

    kek = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"aegisvault:kek:v1",
    ).derive(mk_bytes)

    auth_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"aegisvault:auth:v1",
    ).derive(mk_bytes)

    return bytearray(kek), bytearray(auth_key)


def compute_auth_verifier(auth_key: bytes | bytearray, vault_id: str) -> str:
    """Compute an HMAC-SHA256 authentication verifier tied to the vault identity."""
    msg = f"aegisvault:verify:{vault_id}:v1".encode("utf-8")
    digest = hmac.new(bytes(auth_key), msg, sha256).digest()
    return b64_encode(digest)


def verify_auth_verifier(auth_key: bytes | bytearray, vault_id: str, expected_b64: str) -> bool:
    """Constant-time verification of the master password authentication tag."""
    computed = compute_auth_verifier(auth_key, vault_id)
    return hmac.compare_digest(computed, expected_b64)


def generate_vault_key() -> bytearray:
    """Generate a fresh 256-bit random Data Encryption Key (Vault Key)."""
    return bytearray(secrets.token_bytes(32))


def aes_gcm_encrypt(key: bytes | bytearray, plaintext: bytes, aad: str) -> WrappedKeyEnvelope:
    """Encrypt plaintext with AES-256-GCM, 96-bit random nonce, and bound AAD."""
    if len(key) != 32:
        raise VaultCryptoError("AES-256-GCM requires a 256-bit (32-byte) key.")
    nonce = secrets.token_bytes(12)
    aesgcm = AESGCM(bytes(key))
    ciphertext = aesgcm.encrypt(nonce, plaintext, aad.encode("utf-8"))
    return WrappedKeyEnvelope(
        algorithm="AES-256-GCM",
        nonce_b64=b64_encode(nonce),
        ciphertext_b64=b64_encode(ciphertext),
        aad_context=aad,
    )


def aes_gcm_decrypt(
    key: bytes | bytearray,
    envelope: WrappedKeyEnvelope,
    expected_aad: str,
) -> bytes:
    """Decrypt and authenticate an AES-256-GCM envelope with strict AAD verification."""
    if len(key) != 32:
        raise VaultCryptoError("AES-256-GCM requires a 256-bit (32-byte) key.")
    if envelope.aad_context != expected_aad:
        raise VaultCryptoError("AAD context mismatch; possible ciphertext transplant.")

    nonce = b64_decode(envelope.nonce_b64)
    if len(nonce) != 12:
        raise VaultCryptoError("Invalid AES-GCM nonce length.")
    ciphertext = b64_decode(envelope.ciphertext_b64)

    aesgcm = AESGCM(bytes(key))
    try:
        return aesgcm.decrypt(nonce, ciphertext, expected_aad.encode("utf-8"))
    except InvalidTag as exc:
        raise VaultCryptoError("Ciphertext authentication failed (invalid key or tampered data).") from exc


def keyed_password_fingerprint(vault_key: bytes | bytearray, password: str) -> str:
    """Generate an ephemeral keyed HMAC fingerprint to detect reused passwords safely."""
    digest = hmac.new(bytes(vault_key), password.encode("utf-8"), sha256).hexdigest()
    return digest[:16]
