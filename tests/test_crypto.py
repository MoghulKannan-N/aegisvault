"""Cryptographic unit and tamper-resistance tests for AegisVault."""

from __future__ import annotations

import pytest

from aegisvault.crypto import (
    VaultCryptoError,
    aes_gcm_decrypt,
    aes_gcm_encrypt,
    b64_decode,
    b64_encode,
    build_kdf_params,
    compute_auth_verifier,
    derive_master_key,
    expand_subkeys,
    generate_vault_key,
    keyed_password_fingerprint,
    verify_auth_verifier,
    zeroize,
)
from aegisvault.models import SecurityProfile


def test_kdf_and_hkdf_domain_separation() -> None:
    kdf = build_kdf_params(SecurityProfile.INTERACTIVE)
    mk = derive_master_key("correct horse battery staple", kdf)
    assert len(mk) == 32

    kek, auth_key = expand_subkeys(mk, "vault-uuid-123")
    assert len(kek) == 32
    assert len(auth_key) == 32
    assert bytes(kek) != bytes(auth_key)

    verifier = compute_auth_verifier(auth_key, "vault-uuid-123")
    assert verify_auth_verifier(auth_key, "vault-uuid-123", verifier)
    assert not verify_auth_verifier(auth_key, "vault-uuid-other", verifier)

    # Wrong password produces different verifier
    wrong_mk = derive_master_key("wrong password", kdf)
    _, wrong_auth = expand_subkeys(wrong_mk, "vault-uuid-123")
    assert not verify_auth_verifier(wrong_auth, "vault-uuid-123", verifier)


def test_aes_gcm_roundtrip_and_tamper_detection() -> None:
    vk = generate_vault_key()
    plaintext = b'{"secret":"super-sensitive-credential"}'
    env = aes_gcm_encrypt(vk, plaintext, aad="payload:v1")

    decrypted = aes_gcm_decrypt(vk, env, expected_aad="payload:v1")
    assert decrypted == plaintext

    # AAD mismatch must fail
    with pytest.raises(VaultCryptoError):
        aes_gcm_decrypt(vk, env, expected_aad="payload:v2")

    # Tampered ciphertext must fail authentication tag
    ct_bytes = bytearray(b64_decode(env.ciphertext_b64))
    ct_bytes[0] ^= 0xFF
    tampered = env.model_copy(update={"ciphertext_b64": b64_encode(ct_bytes)})
    with pytest.raises(VaultCryptoError):
        aes_gcm_decrypt(vk, tampered, expected_aad="payload:v1")

    # Wrong key must fail
    wrong_vk = generate_vault_key()
    with pytest.raises(VaultCryptoError):
        aes_gcm_decrypt(wrong_vk, env, expected_aad="payload:v1")


def test_zeroize_clears_buffer() -> None:
    buf = bytearray(b"secret-key-material-32-bytes-len")
    zeroize(buf)
    assert all(b == 0 for b in buf)


def test_keyed_fingerprint_for_reuse_detection() -> None:
    vk = generate_vault_key()
    fp1 = keyed_password_fingerprint(vk, "SharedPass!123")
    fp2 = keyed_password_fingerprint(vk, "SharedPass!123")
    fp3 = keyed_password_fingerprint(vk, "UniquePass!456")
    assert fp1 == fp2
    assert fp1 != fp3
