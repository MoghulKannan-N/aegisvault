import type {
  GeneratedSecret,
  PassphraseOptions,
  PasswordOptions,
  PinOptions,
  SecurityProfile,
  StrengthAnalysis,
  TokenOptions,
  TotpCodeResponse,
  VaultEntry,
  VaultEntryCreate,
  VaultHealthReport,
  VaultSettings,
  VaultStatus,
} from './types';

let inMemorySessionToken: string | null = null;
let onUnauthorizedCallback: (() => void) | null = null;

export function setSessionToken(token: string | null): void {
  inMemorySessionToken = token;
}

export function setOnUnauthorized(cb: () => void): void {
  onUnauthorizedCallback = cb;
}

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

async function request<T>(path: string, init: RequestInit = {}, authenticated = false): Promise<T> {
  const headers = new Headers(init.headers);
  if (!headers.has('Content-Type') && init.body) {
    headers.set('Content-Type', 'application/json');
  }
  if (authenticated && inMemorySessionToken) {
    headers.set('Authorization', `Bearer ${inMemorySessionToken}`);
  }

  const res = await fetch(path, { ...init, headers });

  if (res.status === 401 && authenticated) {
    inMemorySessionToken = null;
    onUnauthorizedCallback?.();
  }

  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const data = await res.json();
      if (data?.detail) {
        detail = typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail);
      }
    } catch {
      // ignore non-json error body
    }
    throw new ApiError(detail, res.status);
  }

  if (res.status === 204) {
    return undefined as T;
  }

  return (await res.json()) as T;
}

export const api = {
  getStatus: () => request<VaultStatus>('/api/vault/status'),

  switchVault: (vault_path: string) =>
    request<VaultStatus>('/api/vault/switch', {
      method: 'POST',
      body: JSON.stringify({ vault_path }),
    }),

  initVault: async (params: {
    vault_name: string;
    master_password: string;
    profile: SecurityProfile;
    overwrite?: boolean;
  }) => {
    const res = await request<{ status: VaultStatus; session_token: string }>('/api/vault/init', {
      method: 'POST',
      body: JSON.stringify(params),
    });
    setSessionToken(res.session_token);
    return res.status;
  },

  unlockVault: async (master_password: string) => {
    const res = await request<{ status: VaultStatus; session_token: string }>('/api/vault/unlock', {
      method: 'POST',
      body: JSON.stringify({ master_password }),
    });
    setSessionToken(res.session_token);
    return res.status;
  },

  lockVault: async () => {
    try {
      await request('/api/vault/lock', { method: 'POST' }, true);
    } finally {
      setSessionToken(null);
    }
  },

  listEntries: (params?: { q?: string; category?: string; favorite?: boolean }) => {
    const qs = new URLSearchParams();
    if (params?.q) qs.set('q', params.q);
    if (params?.category && params.category !== 'all') qs.set('category', params.category);
    if (params?.favorite !== undefined) qs.set('favorite', String(params.favorite));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request<VaultEntry[]>(`/api/vault/entries${suffix}`, {}, true);
  },

  createEntry: (data: VaultEntryCreate) =>
    request<VaultEntry>(
      '/api/vault/entries',
      { method: 'POST', body: JSON.stringify(data) },
      true
    ),

  updateEntry: (id: string, patch: Partial<VaultEntryCreate>) =>
    request<VaultEntry>(
      `/api/vault/entries/${encodeURIComponent(id)}`,
      { method: 'PATCH', body: JSON.stringify(patch) },
      true
    ),

  deleteEntry: (id: string) =>
    request<void>(`/api/vault/entries/${encodeURIComponent(id)}`, { method: 'DELETE' }, true),

  getTotp: (id: string) =>
    request<TotpCodeResponse>(`/api/vault/entries/${encodeURIComponent(id)}/totp`, {}, true),

  getHealthReport: () => request<VaultHealthReport>('/api/vault/health', {}, true),

  updateSettings: (settings: VaultSettings, vault_name?: string) =>
    request<VaultSettings>(
      '/api/vault/settings',
      { method: 'PUT', body: JSON.stringify({ settings, vault_name }) },
      true
    ),

  changeMasterPassword: (params: {
    current_password: string;
    new_password: string;
    new_profile?: SecurityProfile;
  }) =>
    request<{ status: VaultStatus; rotated: boolean }>(
      '/api/vault/master-password',
      { method: 'POST', body: JSON.stringify(params) },
      true
    ),

  importEntries: (entries: VaultEntryCreate[]) =>
    request<{ imported_count: number }>(
      '/api/vault/import',
      { method: 'POST', body: JSON.stringify({ entries }) },
      true
    ),

  downloadEncryptedBackup: async () => {
    const headers = new Headers();
    if (inMemorySessionToken) {
      headers.set('Authorization', `Bearer ${inMemorySessionToken}`);
    }
    const res = await fetch('/api/vault/export/encrypted', { headers });
    if (!res.ok) throw new ApiError('Failed to download encrypted backup', res.status);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegisvault-backup-${new Date().toISOString().slice(0, 10)}.aegis`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },

  generatePassword: (options: PasswordOptions) =>
    request<GeneratedSecret>('/api/generator/password', {
      method: 'POST',
      body: JSON.stringify(options),
    }),

  generatePassphrase: (options: PassphraseOptions) =>
    request<GeneratedSecret>('/api/generator/passphrase', {
      method: 'POST',
      body: JSON.stringify(options),
    }),

  generateToken: (options: TokenOptions) =>
    request<GeneratedSecret>('/api/generator/token', {
      method: 'POST',
      body: JSON.stringify(options),
    }),

  generatePin: (options: PinOptions) =>
    request<GeneratedSecret>('/api/generator/pin', {
      method: 'POST',
      body: JSON.stringify(options),
    }),

  analyzePassword: (password: string) =>
    request<StrengthAnalysis>('/api/generator/analyze', {
      method: 'POST',
      body: JSON.stringify({ password }),
    }),
};
