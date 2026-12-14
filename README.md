# AegisVault — Zero-Knowledge Password Generator & Encrypted Local Vault

**AegisVault** is a local-first, zero-knowledge password manager, CSPRNG secret studio, and security health auditor built to eliminate password reuse across accounts.

All vault data is encrypted locally on disk using **Argon2id** key derivation, **HKDF-SHA256** domain-separated subkeys, and **AES-256-GCM** authenticated encryption. Your master password and plaintext secrets are never written to disk, logged, or transmitted over the network.

---

## Key Features

- **Cryptographically Secure Generator Studio**
  - **Random Passwords**: OS CSPRNG (`secrets`) with zero modulo bias, length `8–128`, customizable character sets, ambiguous character exclusion (`0, O, o, 1, l, I, |`), guaranteed character class coverage, and sequential/repeating character avoidance.
  - **Diceware Passphrases**: Built-in 1,936-word curated wordlist (~10.9 bits/word), customizable separators, casing modes, and optional digits/symbols.
  - **Developer Tokens & PINs**: URL-safe Base64, Hexadecimal, UUID v4, and constrained numeric PINs.
  - **Real-Time Entropy & Crack-Time Analyzer**: Calculates pool size, Shannon/effective entropy bits, pattern warnings, and estimated crack times against both raw GPU clusters and Argon2id-hardened attacks.
- **Encrypted Local Vault (`.aegis`)**
  - Envelope encryption separating the **Master Key**, **Key Encryption Key (KEK)**, **Auth Key**, and **256-bit Vault Key (VK)**.
  - Atomic file writes (`tmp` + `fsync` + `os.replace`) with automatic rolling `.bak` backups.
  - Per-entry **Password History** tracking when credentials are rotated.
  - Built-in **RFC 6238 TOTP 2FA** live 6-digit authenticator code generator.
  - Configurable **Idle Auto-Lock**, **Clipboard Auto-Clear**, and **Brute-Force Exponential Backoff**.
- **Password Health & Reuse Audit**
  - Detects **Reused Passwords** across accounts using keyed HMAC fingerprints (solving credential-stuffing risk).
  - Flags **Weak** and **Stale** passwords with one-click rotation to unique high-entropy credentials.
- **Full-Stack Interface & Rich CLI**
  - **Web UI**: React 19 + TypeScript + Tailwind CSS dark security console served locally via FastAPI (`127.0.0.1`).
  - **CLI (`aegis`)**: Typer + Rich terminal commands for scripting, headless servers, and rapid credential lookups.

---

## Cryptographic Architecture

```mermaid
flowchart TD
    MP["Master Password + 256-bit CSPRNG Salt"] -->|"Argon2id (64 MiB / 128 MiB)"| MK["256-bit Master Key (MK)"]
    MK -->|"HKDF-SHA256 ('aegisvault:kek:v1')"| KEK["256-bit Key Encryption Key (KEK)"]
    MK -->|"HKDF-SHA256 ('aegisvault:auth:v1')"| AK["256-bit Auth Key (AK)"]
    AK -->|"HMAC-SHA256"| VER["Auth Verifier Tag (Constant-Time Check)"]
    VK["256-bit Random Vault Key (VK)"] -->|"Wrapped via AES-256-GCM + AAD"| WVK["Wrapped Vault Key"]
    KEK --> WVK
    DATA["Plaintext Vault Payload (JSON)"] -->|"Encrypted via AES-256-GCM + AAD"| PAY["Authenticated Ciphertext"]
    VK --> PAY
```

See [SECURITY.md](SECURITY.md) for the complete threat model and specification.

---

## Quickstart

### 1. Setup Environment

```powershell
# Activate virtual environment (or create with Python 3.11+)
.\.venv\Scripts\Activate.ps1

# Install package in editable mode with dev tools
pip install -e ".[dev]"

# Build the React frontend production bundle
cd frontend
npm install
npm run build
cd ..
```

### 2. Launch the Local Web Application

```powershell
# Using the launcher script (starts local server & opens browser)
.\start.ps1

# Or directly via the CLI
aegis serve
```

The server binds strictly to `http://127.0.0.1:8420` and serves the compiled React UI alongside the local REST API.

---

## CLI Reference (`aegis`)

| Command | Description |
| :--- | :--- |
| `aegis gen -l 24 -a` | Generate a 24-char password excluding ambiguous characters |
| `aegis passphrase -w 6 --symbol` | Generate a 6-word Diceware passphrase with a symbol |
| `aegis token -f base64url -b 32` | Generate a 256-bit API secret token |
| `aegis pin -l 6` | Generate a non-repeating, non-sequential 6-digit PIN |
| `aegis analyze` | Evaluate the entropy and crack time of a password |
| `aegis init --name "Work"` | Initialize a new Argon2id + AES-256-GCM `.aegis` vault |
| `aegis add --title GitHub --generate` | Add a credential with an auto-generated password |
| `aegis list` | List stored entries (passwords masked) |
| `aegis get <id-prefix> --reveal` | Inspect an entry and generate live TOTP 2FA code |
| `aegis audit` | Run the security audit (reused, weak, stale passwords) |
| `aegis rotate-master` | Rotate the master password and underlying 256-bit Vault Key |
| `aegis serve` | Launch the local FastAPI + React web application |

---

## Project Structure

```text
├── backend/aegisvault/
│   ├── api.py          # FastAPI local REST API & SPA static server
│   ├── cli.py          # Typer + Rich terminal interface
│   ├── crypto.py       # Argon2id, HKDF-SHA256, AES-256-GCM, key zeroization
│   ├── generator.py    # CSPRNG password, passphrase, token, PIN & entropy engine
│   ├── health.py       # Password reuse, strength & staleness audit engine
│   ├── models.py       # Pydantic v2 schemas & vault envelope contracts
│   ├── storage.py      # Atomic .aegis persistence, lock/auto-lock & rate limiting
│   ├── totp.py         # RFC 6238 TOTP 2FA generator
│   └── wordlist.json   # Curated 1,936-word Diceware wordlist
├── frontend/           # React 19 + TypeScript + Vite + Tailwind CSS v4 UI
├── tests/              # Pytest unit, crypto, storage, API, and CLI tests
├── pyproject.toml      # Python packaging & tool configuration
├── SECURITY.md         # Threat model & cryptographic specification
└── start.ps1           # One-command local launcher
```

---

## Running Tests

```powershell
# Backend unit, security, API, and CLI tests
.\.venv\Scripts\pytest.exe

# Frontend TypeScript check & production build
cd frontend && npm run build
```
