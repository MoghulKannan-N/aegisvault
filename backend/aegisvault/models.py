"""Pydantic data models and schemas for AegisVault."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp string."""
    return datetime.now(timezone.utc).isoformat()


class SecurityProfile(str, Enum):
    """Predefined Argon2id key derivation security profiles."""

    INTERACTIVE = "interactive"
    STANDARD = "standard"
    HIGH = "high"


class EntryCategory(str, Enum):
    """Supported vault entry categories."""

    LOGIN = "login"
    DEVELOPER = "developer"
    FINANCE = "finance"
    WORK = "work"
    PERSONAL = "personal"
    SECURE_NOTE = "secure_note"


class GeneratorMode(str, Enum):
    """Secret generation modes."""

    PASSWORD = "password"
    PASSPHRASE = "passphrase"
    TOKEN = "token"
    PIN = "pin"


class KdfParams(BaseModel):
    """Key derivation parameters stored in the vault envelope header."""

    algorithm: Literal["argon2id"] = "argon2id"
    salt_b64: str
    memory_cost_kib: int = Field(ge=8192, le=1048576)
    time_cost: int = Field(ge=1, le=20)
    parallelism: int = Field(ge=1, le=16)
    hash_len: int = Field(default=32, ge=32, le=64)


class WrappedKeyEnvelope(BaseModel):
    """AES-256-GCM authenticated ciphertext container."""

    algorithm: Literal["AES-256-GCM"] = "AES-256-GCM"
    nonce_b64: str
    ciphertext_b64: str
    aad_context: str


class VaultEnvelope(BaseModel):
    """On-disk versioned encrypted vault container (.aegis)."""

    format_version: int = 1
    vault_id: str
    vault_name: str
    created_at: str
    updated_at: str
    kdf: KdfParams
    auth_verifier_hmac_b64: str
    wrapped_vault_key: WrappedKeyEnvelope
    encrypted_payload: WrappedKeyEnvelope


class PasswordHistoryItem(BaseModel):
    """Historical rotated password entry."""

    password: str
    changed_at: str


class CustomField(BaseModel):
    """Custom key-value metadata attached to a vault entry."""

    label: str = Field(min_length=1, max_length=64)
    value: str = Field(default="", max_length=4096)
    is_secret: bool = False


class VaultEntryCreate(BaseModel):
    """Input schema for creating a new vault entry."""

    title: str = Field(min_length=1, max_length=128)
    username: str = Field(default="", max_length=256)
    password: str = Field(default="", max_length=4096)
    url: str = Field(default="", max_length=2048)
    category: EntryCategory = EntryCategory.LOGIN
    tags: list[str] = Field(default_factory=list, max_length=20)
    notes: str = Field(default="", max_length=16384)
    totp_secret: str = Field(default="", max_length=256)
    favorite: bool = False
    custom_fields: list[CustomField] = Field(default_factory=list, max_length=25)

    @field_validator("tags")
    @classmethod
    def clean_tags(cls, value: list[str]) -> list[str]:
        seen: set[str] = set()
        cleaned: list[str] = []
        for tag in value:
            norm = tag.strip().lower()
            if norm and norm not in seen:
                seen.add(norm)
                cleaned.append(norm[:32])
        return cleaned


class VaultEntryUpdate(BaseModel):
    """Partial update schema for an existing vault entry."""

    title: str | None = Field(default=None, min_length=1, max_length=128)
    username: str | None = Field(default=None, max_length=256)
    password: str | None = Field(default=None, max_length=4096)
    url: str | None = Field(default=None, max_length=2048)
    category: EntryCategory | None = None
    tags: list[str] | None = Field(default=None, max_length=20)
    notes: str | None = Field(default=None, max_length=16384)
    totp_secret: str | None = Field(default=None, max_length=256)
    favorite: bool | None = None
    custom_fields: list[CustomField] | None = Field(default=None, max_length=25)


class VaultEntry(BaseModel):
    """Full decrypted vault entry stored inside the encrypted payload."""

    id: str = Field(default_factory=lambda: str(uuid4()))
    title: str
    username: str = ""
    password: str = ""
    url: str = ""
    category: EntryCategory = EntryCategory.LOGIN
    tags: list[str] = Field(default_factory=list)
    notes: str = ""
    totp_secret: str = ""
    favorite: bool = False
    custom_fields: list[CustomField] = Field(default_factory=list)
    password_history: list[PasswordHistoryItem] = Field(default_factory=list)
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)
    password_updated_at: str = Field(default_factory=utc_now_iso)


class VaultSettings(BaseModel):
    """User-configurable vault security settings."""

    auto_lock_minutes: int = Field(default=5, ge=1, le=120)
    clipboard_clear_seconds: int = Field(default=20, ge=5, le=300)
    stale_password_days: int = Field(default=90, ge=7, le=365)


class VaultPayload(BaseModel):
    """Plaintext payload encrypted under the 256-bit Vault Key."""

    vault_id: str
    vault_name: str
    settings: VaultSettings = Field(default_factory=VaultSettings)
    entries: list[VaultEntry] = Field(default_factory=list)


class PasswordOptions(BaseModel):
    """Options for cryptographically secure random password generation."""

    length: int = Field(default=20, ge=8, le=128)
    uppercase: bool = True
    lowercase: bool = True
    digits: bool = True
    symbols: bool = True
    custom_symbols: str = Field(default="!@#$%^&*()-_=+[]{}:;,.?", max_length=64)
    exclude_ambiguous: bool = False
    require_each_selected: bool = True
    avoid_sequential: bool = False
    avoid_repeating: bool = False


class PassphraseOptions(BaseModel):
    """Options for Diceware-style memorable passphrase generation."""

    word_count: int = Field(default=5, ge=3, le=12)
    separator: Literal["-", "_", ".", " ", "/"] = "-"
    capitalize: Literal["title", "lower", "upper", "random"] = "title"
    include_number: bool = True
    include_symbol: bool = False


class TokenOptions(BaseModel):
    """Options for developer API token / secret generation."""

    format: Literal["hex", "base64url", "uuid"] = "base64url"
    byte_length: int = Field(default=32, ge=16, le=64)


class PinOptions(BaseModel):
    """Options for secure numeric PIN generation."""

    length: int = Field(default=6, ge=4, le=16)
    avoid_repeating: bool = True
    avoid_sequential: bool = True


class StrengthAnalysis(BaseModel):
    """Detailed cryptographic entropy and strength assessment."""

    entropy_bits: float
    pool_size: int
    length: int
    score: int = Field(ge=0, le=100)
    label: Literal["Critical", "Weak", "Fair", "Strong", "Very Strong"]
    crack_time_offline_fast: str
    crack_time_argon2id: str
    warnings: list[str] = Field(default_factory=list)
    charset_breakdown: dict[str, int] = Field(default_factory=dict)


class GeneratedSecret(BaseModel):
    """Generated secret together with its cryptographic strength analysis."""

    value: str
    mode: GeneratorMode
    analysis: StrengthAnalysis


class ReusedPasswordGroup(BaseModel):
    """Group of vault entries sharing the exact same password."""

    fingerprint_id: str
    count: int
    entry_ids: list[str]
    entry_titles: list[str]
    risk_level: Literal["high", "critical"]


class WeakPasswordIssue(BaseModel):
    """Vault entry with insufficient password strength."""

    entry_id: str
    title: str
    username: str
    entropy_bits: float
    label: str
    warnings: list[str]


class StalePasswordIssue(BaseModel):
    """Vault entry whose password exceeds the configured rotation threshold."""

    entry_id: str
    title: str
    username: str
    days_old: int
    password_updated_at: str


class VaultHealthReport(BaseModel):
    """Comprehensive security audit report for the unlocked vault."""

    overall_score: int = Field(ge=0, le=100)
    grade: Literal["A+", "A", "B", "C", "D", "F"]
    total_entries: int
    entries_with_passwords: int
    reused_groups: list[ReusedPasswordGroup]
    reused_entries_count: int
    weak_entries: list[WeakPasswordIssue]
    stale_entries: list[StalePasswordIssue]
    totp_enabled_count: int
    strong_count: int


class TotpCodeResponse(BaseModel):
    """Live RFC 6238 TOTP verification code and remaining validity window."""

    code: str
    period_seconds: int = 30
    remaining_seconds: int
