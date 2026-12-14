export type SecurityProfile = 'interactive' | 'standard' | 'high';

export type EntryCategory =
  | 'login'
  | 'developer'
  | 'finance'
  | 'work'
  | 'personal'
  | 'secure_note';

export type GeneratorMode = 'password' | 'passphrase' | 'token' | 'pin';

export interface VaultSettings {
  auto_lock_minutes: number;
  clipboard_clear_seconds: number;
  stale_password_days: number;
}

export interface KdfSummary {
  algorithm: string;
  memory_cost_kib: number;
  time_cost: number;
  parallelism: number;
  hash_len: number;
}

export interface VaultStatus {
  vault_path: string;
  exists: boolean;
  unlocked: boolean;
  failed_attempts: number;
  cooldown_remaining_seconds: number;
  vault_id?: string;
  vault_name?: string;
  format_version?: number;
  created_at?: string;
  updated_at?: string;
  cipher?: string;
  key_hierarchy?: string;
  kdf?: KdfSummary;
  entry_count?: number;
  settings?: VaultSettings;
  auto_lock_remaining_seconds?: number;
}

export interface PasswordHistoryItem {
  password: string;
  changed_at: string;
}

export interface CustomField {
  label: string;
  value: string;
  is_secret: boolean;
}

export interface VaultEntry {
  id: string;
  title: string;
  username: string;
  password: string;
  url: string;
  category: EntryCategory;
  tags: string[];
  notes: string;
  totp_secret: string;
  favorite: boolean;
  custom_fields: CustomField[];
  password_history: PasswordHistoryItem[];
  created_at: string;
  updated_at: string;
  password_updated_at: string;
}

export interface VaultEntryCreate {
  title: string;
  username: string;
  password: string;
  url: string;
  category: EntryCategory;
  tags: string[];
  notes: string;
  totp_secret: string;
  favorite: boolean;
  custom_fields: CustomField[];
}

export interface PasswordOptions {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  digits: boolean;
  symbols: boolean;
  custom_symbols: string;
  exclude_ambiguous: boolean;
  require_each_selected: boolean;
  avoid_sequential: boolean;
  avoid_repeating: boolean;
}

export interface PassphraseOptions {
  word_count: number;
  separator: '-' | '_' | '.' | ' ' | '/';
  capitalize: 'title' | 'lower' | 'upper' | 'random';
  include_number: boolean;
  include_symbol: boolean;
}

export interface TokenOptions {
  format: 'hex' | 'base64url' | 'uuid';
  byte_length: number;
}

export interface PinOptions {
  length: number;
  avoid_repeating: boolean;
  avoid_sequential: boolean;
}

export interface StrengthAnalysis {
  entropy_bits: number;
  pool_size: number;
  length: number;
  score: number;
  label: 'Critical' | 'Weak' | 'Fair' | 'Strong' | 'Very Strong';
  crack_time_offline_fast: string;
  crack_time_argon2id: string;
  warnings: string[];
  charset_breakdown: Record<string, number>;
}

export interface GeneratedSecret {
  value: string;
  mode: GeneratorMode;
  analysis: StrengthAnalysis;
}

export interface ReusedPasswordGroup {
  fingerprint_id: string;
  count: number;
  entry_ids: string[];
  entry_titles: string[];
  risk_level: 'high' | 'critical';
}

export interface WeakPasswordIssue {
  entry_id: string;
  title: string;
  username: string;
  entropy_bits: number;
  label: string;
  warnings: string[];
}

export interface StalePasswordIssue {
  entry_id: string;
  title: string;
  username: string;
  days_old: number;
  password_updated_at: string;
}

export interface VaultHealthReport {
  overall_score: number;
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  total_entries: number;
  entries_with_passwords: number;
  reused_groups: ReusedPasswordGroup[];
  reused_entries_count: number;
  weak_entries: WeakPasswordIssue[];
  stale_entries: StalePasswordIssue[];
  totp_enabled_count: number;
  strong_count: number;
}

export interface TotpCodeResponse {
  code: string;
  period_seconds: number;
  remaining_seconds: number;
}
