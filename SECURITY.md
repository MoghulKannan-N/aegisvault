# Security Model & Cryptographic Specification

AegisVault is engineered on a **local-first, zero-knowledge** security model.

## 1. Threat Model

### Protected Against
- **Offline Brute-Force & GPU/ASIC Cracking**: Master password key derivation uses **Argon2id (RFC 9106)** with memory-hard parameters (`64 MiB` Standard / `128 MiB` High Assurance) and a 256-bit CSPRNG salt.
- **Ciphertext Tampering & Key/Entry Transplantation**: All encrypted envelopes use **AES-256-GCM** with bound **Associated Authenticated Data (AAD)** (`wrap-vk:<vault_id>:v1`, `payload:<vault_id>:v1`). Any bit flip or AAD mismatch triggers an `InvalidTag` authentication failure before decryption.
- **Nonce Reuse**: Every encryption operation generates a fresh 96-bit (`12`-byte) nonce via `secrets.token_bytes(12)`.
- **Local Brute-Force on Unlocked Server**: Repeated failed unlock attempts trigger exponential cooldown backoff (starting after 3 failed attempts, up to 30 seconds).
- **HTTP Caching / Browser Storage Leakage**:
  - The API binds exclusively to `127.0.0.1` and enforces `Cache-Control: no-store, no-cache` on all `/api/*` endpoints.
  - Ephemeral session bearer tokens are stored solely in browser JavaScript memory (never in `localStorage` or `sessionStorage`).
- **Crash Corruption**: Vault saves write to a temporary file, call `flush()` + `os.fsync()`, preserve a rolling `.bak` backup, and atomically swap via `os.replace()`.

### Out of Scope
- An active OS-level keylogger or memory scraper running with the same user privileges while the vault is actively unlocked.

## 2. Key Hierarchy (`v1`)

1. **Master Key (`MK`, 256-bit)**: Derived from `(master_password, 32-byte salt)` via Argon2id.
2. **Subkeys via HKDF-SHA256** (salt = `vault_id`):
   - **Key Encryption Key (`KEK`, 256-bit)**: `info = b"aegisvault:kek:v1"`
   - **Auth Key (`AK`, 256-bit)**: `info = b"aegisvault:auth:v1"`
3. **Auth Verifier**: `HMAC-SHA256(AK, "aegisvault:verify:<vault_id>:v1")`, verified with `hmac.compare_digest()`.
4. **Vault Key (`VK`, 256-bit)**: Randomly generated CSPRNG Data Encryption Key wrapped by `KEK` via AES-256-GCM.
5. **Vault Payload**: Serialized JSON encrypted under `VK` via AES-256-GCM.

On master password rotation (`change_master_password`), a brand-new `MK`, `KEK`, `AK`, and fresh `VK` are generated and persisted atomically, while old mutable `bytearray` key buffers are overwritten in-place (`zeroize`).
