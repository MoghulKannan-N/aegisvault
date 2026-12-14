import React, { useState } from 'react';
import {
  Check,
  Cpu,
  Download,
  KeyRound,
  Settings,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import { api } from '../api';
import type { SecurityProfile, VaultEntryCreate, VaultSettings, VaultStatus } from '../types';

interface Props {
  status: VaultStatus;
  onRefresh: () => Promise<void>;
}

export const SettingsPanel: React.FC<Props> = ({ status, onRefresh }) => {
  const [vaultName, setVaultName] = useState(status.vault_name ?? 'Personal Vault');
  const [settings, setSettings] = useState<VaultSettings>(
    status.settings ?? {
      auto_lock_minutes: 5,
      clipboard_clear_seconds: 20,
      stale_password_days: 90,
    }
  );
  const [settingsSaved, setSettingsSaved] = useState(false);

  const [curPw, setCurPw] = useState('');
  const [newPw, setNewPw] = useState('');
  const [confirmPw, setConfirmPw] = useState('');
  const [newProfile, setNewProfile] = useState<SecurityProfile>('standard');
  const [rotateStatus, setRotateStatus] = useState<{ ok: boolean; msg: string } | null>(null);
  const [rotating, setRotating] = useState(false);

  const [importStatus, setImportStatus] = useState<string | null>(null);

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    await api.updateSettings(settings, vaultName);
    setSettingsSaved(true);
    setTimeout(() => setSettingsSaved(false), 2000);
    await onRefresh();
  };

  const handleRotateMaster = async (e: React.FormEvent) => {
    e.preventDefault();
    setRotateStatus(null);
    if (newPw.length < 8) {
      setRotateStatus({ ok: false, msg: 'New master password must be at least 8 characters.' });
      return;
    }
    if (newPw !== confirmPw) {
      setRotateStatus({ ok: false, msg: 'New master passwords do not match.' });
      return;
    }
    setRotating(true);
    try {
      await api.changeMasterPassword({
        current_password: curPw,
        new_password: newPw,
        new_profile: newProfile,
      });
      setCurPw('');
      setNewPw('');
      setConfirmPw('');
      setRotateStatus({
        ok: true,
        msg: 'Master password and 256-bit Vault Key rotated successfully.',
      });
      await onRefresh();
    } catch (err) {
      setRotateStatus({
        ok: false,
        msg: err instanceof Error ? err.message : 'Master password rotation failed.',
      });
    } finally {
      setRotating(false);
    }
  };

  const handleImportFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setImportStatus(null);
    try {
      const text = await file.text();
      const parsed = JSON.parse(text);
      const rawEntries = Array.isArray(parsed) ? parsed : parsed.entries;
      if (!Array.isArray(rawEntries) || rawEntries.length === 0) {
        throw new Error('JSON must be an array of entry objects or { "entries": [...] }');
      }
      const normalized: VaultEntryCreate[] = rawEntries.map((item) => ({
        title: String(item.title ?? 'Imported Entry'),
        username: String(item.username ?? ''),
        password: String(item.password ?? ''),
        url: String(item.url ?? ''),
        category: item.category ?? 'login',
        tags: Array.isArray(item.tags) ? item.tags : [],
        notes: String(item.notes ?? ''),
        totp_secret: String(item.totp_secret ?? ''),
        favorite: Boolean(item.favorite),
        custom_fields: Array.isArray(item.custom_fields) ? item.custom_fields : [],
      }));
      const res = await api.importEntries(normalized);
      setImportStatus(`Imported ${res.imported_count} credential(s) into encrypted vault.`);
      await onRefresh();
    } catch (err) {
      setImportStatus(err instanceof Error ? err.message : 'Import failed');
    } finally {
      e.target.value = '';
    }
  };

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
      {/* Vault Security Policies */}
      <form
        onSubmit={handleSaveSettings}
        className="rounded-2xl border border-slate-800 bg-slate-900/60 p-6 space-y-4"
      >
        <div className="flex items-center gap-2 border-b border-slate-800 pb-3">
          <Settings className="h-4 w-4 text-emerald-400" />
          <h3 className="text-base font-semibold text-white">Security & Session Policies</h3>
        </div>

        <div>
          <label className="mb-1.5 block text-xs text-slate-400">Vault Display Name</label>
          <input
            type="text"
            value={vaultName}
            onChange={(e) => setVaultName(e.target.value)}
            className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-white focus:border-emerald-500 focus:outline-none"
          />
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <div>
            <label className="mb-1.5 block text-xs text-slate-400">Auto-Lock (mins)</label>
            <input
              type="number"
              min={1}
              max={120}
              value={settings.auto_lock_minutes}
              onChange={(e) =>
                setSettings({ ...settings, auto_lock_minutes: Number(e.target.value) })
              }
              className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-white focus:border-emerald-500 focus:outline-none"
            />
          </div>
          <div>
            <label className="mb-1.5 block text-xs text-slate-400">Clipboard Clear (sec)</label>
            <input
              type="number"
              min={5}
              max={300}
              value={settings.clipboard_clear_seconds}
              onChange={(e) =>
                setSettings({ ...settings, clipboard_clear_seconds: Number(e.target.value) })
              }
              className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-white focus:border-emerald-500 focus:outline-none"
            />
          </div>
          <div>
            <label className="mb-1.5 block text-xs text-slate-400">Stale Age (days)</label>
            <input
              type="number"
              min={7}
              max={365}
              value={settings.stale_password_days}
              onChange={(e) =>
                setSettings({ ...settings, stale_password_days: Number(e.target.value) })
              }
              className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-white focus:border-emerald-500 focus:outline-none"
            />
          </div>
        </div>

        <div className="pt-2">
          <button
            type="submit"
            className="inline-flex items-center gap-2 rounded-xl bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
          >
            {settingsSaved ? <Check className="h-3.5 w-3.5" /> : <ShieldCheck className="h-3.5 w-3.5" />}
            {settingsSaved ? 'Policies Saved' : 'Save Policies'}
          </button>
        </div>
      </form>

      {/* Master Password & Key Rotation */}
      <form
        onSubmit={handleRotateMaster}
        className="rounded-2xl border border-slate-800 bg-slate-900/60 p-6 space-y-4"
      >
        <div className="flex items-center gap-2 border-b border-slate-800 pb-3">
          <KeyRound className="h-4 w-4 text-emerald-400" />
          <h3 className="text-base font-semibold text-white">Master Password & Key Rotation</h3>
        </div>

        <input
          type="password"
          required
          value={curPw}
          onChange={(e) => setCurPw(e.target.value)}
          placeholder="Current master password"
          className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2 font-mono text-sm text-white focus:border-emerald-500 focus:outline-none"
        />
        <input
          type="password"
          required
          value={newPw}
          onChange={(e) => setNewPw(e.target.value)}
          placeholder="New master password (min 8 chars)"
          className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2 font-mono text-sm text-white focus:border-emerald-500 focus:outline-none"
        />
        <input
          type="password"
          required
          value={confirmPw}
          onChange={(e) => setConfirmPw(e.target.value)}
          placeholder="Confirm new master password"
          className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2 font-mono text-sm text-white focus:border-emerald-500 focus:outline-none"
        />
        <select
          value={newProfile}
          onChange={(e) => setNewProfile(e.target.value as SecurityProfile)}
          className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2 text-xs text-slate-200 focus:border-emerald-500 focus:outline-none"
        >
          <option value="standard">Argon2id Standard (64 MiB)</option>
          <option value="high">Argon2id High Assurance (128 MiB)</option>
          <option value="interactive">Argon2id Interactive (16 MiB)</option>
        </select>

        {rotateStatus && (
          <div
            className={`rounded-xl border px-3 py-2 text-xs ${
              rotateStatus.ok
                ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200'
                : 'border-rose-500/30 bg-rose-500/10 text-rose-300'
            }`}
          >
            {rotateStatus.msg}
          </div>
        )}

        <button
          type="submit"
          disabled={rotating}
          className="inline-flex items-center gap-2 rounded-xl border border-emerald-500/40 bg-emerald-500/15 px-4 py-2 text-xs font-semibold text-emerald-300 hover:bg-emerald-500/25 disabled:opacity-50"
        >
          {rotating ? 'Rotating Keys...' : 'Rotate Master Password & Vault Key'}
        </button>
      </form>

      {/* Backup & Import */}
      <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-6 space-y-4">
        <div className="flex items-center gap-2 border-b border-slate-800 pb-3">
          <Download className="h-4 w-4 text-emerald-400" />
          <h3 className="text-base font-semibold text-white">Encrypted Backup & Import</h3>
        </div>
        <p className="text-xs text-slate-400 leading-relaxed">
          Download your authenticated <span className="font-mono text-slate-200">.aegis</span>{' '}
          encrypted vault bundle for offline backup, or bulk-import credentials from JSON.
        </p>

        <div className="flex flex-wrap gap-3">
          <button
            type="button"
            onClick={() => void api.downloadEncryptedBackup()}
            className="inline-flex items-center gap-2 rounded-xl border border-slate-700 bg-slate-950 px-4 py-2 text-xs font-semibold text-slate-200 hover:border-slate-600"
          >
            <Download className="h-3.5 w-3.5 text-emerald-400" />
            Export Encrypted .aegis Backup
          </button>

          <label className="inline-flex cursor-pointer items-center gap-2 rounded-xl border border-slate-700 bg-slate-950 px-4 py-2 text-xs font-semibold text-slate-200 hover:border-slate-600">
            <Upload className="h-3.5 w-3.5 text-sky-400" />
            Import JSON Entries
            <input type="file" accept=".json" onChange={handleImportFile} className="hidden" />
          </label>
        </div>

        {importStatus && (
          <div className="rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-200">
            {importStatus}
          </div>
        )}
      </div>

      {/* Live Cryptographic Specification Inspector */}
      <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-6 space-y-3">
        <div className="flex items-center gap-2 border-b border-slate-800 pb-3">
          <Cpu className="h-4 w-4 text-emerald-400" />
          <h3 className="text-base font-semibold text-white">Cryptographic Architecture</h3>
        </div>
        <div className="space-y-2 font-mono text-xs">
          <div className="flex justify-between border-b border-slate-800/70 py-1.5">
            <span className="text-slate-500">Vault UUID</span>
            <span className="text-slate-200">{status.vault_id}</span>
          </div>
          <div className="flex justify-between border-b border-slate-800/70 py-1.5">
            <span className="text-slate-500">Key Derivation</span>
            <span className="text-emerald-300">
              {status.kdf?.algorithm.toUpperCase()} ({Math.round((status.kdf?.memory_cost_kib ?? 0) / 1024)} MiB, t={status.kdf?.time_cost}, p={status.kdf?.parallelism})
            </span>
          </div>
          <div className="flex justify-between border-b border-slate-800/70 py-1.5">
            <span className="text-slate-500">Key Hierarchy</span>
            <span className="text-slate-200">{status.key_hierarchy}</span>
          </div>
          <div className="flex justify-between border-b border-slate-800/70 py-1.5">
            <span className="text-slate-500">AEAD Cipher</span>
            <span className="text-emerald-300">{status.cipher} (96-bit CSPRNG Nonce + AAD)</span>
          </div>
          <div className="flex justify-between py-1.5">
            <span className="text-slate-500">Storage Path</span>
            <span className="truncate max-w-[260px] text-slate-300" title={status.vault_path}>
              {status.vault_path}
            </span>
          </div>
        </div>
      </div>
    </div>
  );
};
