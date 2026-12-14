import React, { useEffect, useState } from 'react';
import {
  Cpu,
  Eye,
  EyeOff,
  FolderOpen,
  KeyRound,
  Lock,
  PlusCircle,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { api } from '../api';
import type { SecurityProfile, StrengthAnalysis, VaultStatus } from '../types';
import { GeneratorStudio } from './GeneratorStudio';
import { StrengthMeter } from './StrengthMeter';

interface Props {
  status: VaultStatus;
  onUnlocked: (newStatus: VaultStatus) => void;
  onStatusRefresh: () => Promise<void>;
}

export const VaultGate: React.FC<Props> = ({ status, onUnlocked, onStatusRefresh }) => {
  const [mode, setMode] = useState<'unlock' | 'create'>(status.exists ? 'unlock' : 'create');
  const [showGenerator, setShowGenerator] = useState(false);

  const [vaultName, setVaultName] = useState('Personal Vault');
  const [masterPassword, setMasterPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [profile, setProfile] = useState<SecurityProfile>('standard');
  const [showPw, setShowPw] = useState(false);
  const [pwAnalysis, setPwAnalysis] = useState<StrengthAnalysis | null>(null);

  const [switchingPath, setSwitchingPath] = useState(false);
  const [customPath, setCustomPath] = useState(status.vault_path);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setMode(status.exists ? 'unlock' : 'create');
    setCustomPath(status.vault_path);
  }, [status.exists, status.vault_path]);

  useEffect(() => {
    if (mode !== 'create' || !masterPassword) {
      setPwAnalysis(null);
      return;
    }
    const timer = setTimeout(() => {
      void api.analyzePassword(masterPassword).then(setPwAnalysis).catch(() => {});
    }, 180);
    return () => clearTimeout(timer);
  }, [masterPassword, mode]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (mode === 'create') {
      if (masterPassword.length < 8) {
        setError('Master password must be at least 8 characters long.');
        return;
      }
      if (masterPassword !== confirmPassword) {
        setError('Master passwords do not match.');
        return;
      }
    }

    setLoading(true);
    try {
      const nextStatus =
        mode === 'create'
          ? await api.initVault({
              vault_name: vaultName,
              master_password: masterPassword,
              profile,
              overwrite: status.exists,
            })
          : await api.unlockVault(masterPassword);
      setMasterPassword('');
      setConfirmPassword('');
      onUnlocked(nextStatus);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed');
      await onStatusRefresh();
    } finally {
      setLoading(false);
    }
  };

  const handleSwitchVault = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      await api.switchVault(customPath);
      setSwitchingPath(false);
      await onStatusRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to switch vault path');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-[radial-gradient(ellipse_at_top,_var(--tw-gradient-stops))] from-emerald-950/30 via-slate-950 to-slate-950 px-4 py-10">
      <div className="mx-auto max-w-4xl space-y-6">
        {/* Brand Header */}
        <div className="flex flex-col items-center text-center">
          <div className="mb-3 flex h-14 w-14 items-center justify-center rounded-2xl border border-emerald-500/30 bg-emerald-500/10 shadow-lg shadow-emerald-500/10">
            <ShieldCheck className="h-7 w-7 text-emerald-400" />
          </div>
          <h1 className="text-3xl font-bold tracking-tight text-white">AegisVault</h1>
          <p className="mt-1.5 max-w-lg text-sm text-slate-400">
            Zero-knowledge local password vault & CSPRNG studio powered by{' '}
            <span className="font-mono text-emerald-400">Argon2id</span> +{' '}
            <span className="font-mono text-emerald-400">AES-256-GCM</span>.
          </p>
        </div>

        {/* Toggle Gate vs Standalone Generator */}
        <div className="flex justify-center">
          <div className="inline-flex rounded-xl border border-slate-800 bg-slate-900/80 p-1">
            <button
              type="button"
              onClick={() => setShowGenerator(false)}
              className={`inline-flex items-center gap-2 rounded-lg px-4 py-2 text-xs font-medium transition ${
                !showGenerator
                  ? 'bg-slate-800 text-white shadow'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Lock className="h-3.5 w-3.5 text-emerald-400" />
              Encrypted Vault
            </button>
            <button
              type="button"
              onClick={() => setShowGenerator(true)}
              className={`inline-flex items-center gap-2 rounded-lg px-4 py-2 text-xs font-medium transition ${
                showGenerator
                  ? 'bg-slate-800 text-white shadow'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Sparkles className="h-3.5 w-3.5 text-emerald-400" />
              Quick Password Generator
            </button>
          </div>
        </div>

        {showGenerator ? (
          <div className="rounded-3xl border border-slate-800 bg-slate-900/60 p-6 shadow-2xl backdrop-blur">
            <GeneratorStudio />
          </div>
        ) : (
          <div className="mx-auto max-w-lg rounded-3xl border border-slate-800 bg-slate-900/70 p-7 shadow-2xl backdrop-blur">
            {/* Vault Path Selector */}
            <div className="mb-5 rounded-xl border border-slate-800 bg-slate-950/70 p-3">
              <div className="flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="text-[11px] uppercase tracking-wider text-slate-500">
                    Local Vault File
                  </div>
                  <div className="truncate font-mono text-xs text-slate-300" title={status.vault_path}>
                    {status.vault_path}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => setSwitchingPath(!switchingPath)}
                  className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-slate-800 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-300 hover:border-slate-700"
                >
                  <FolderOpen className="h-3.5 w-3.5" />
                  Switch
                </button>
              </div>

              {switchingPath && (
                <form onSubmit={handleSwitchVault} className="mt-3 flex gap-2">
                  <input
                    type="text"
                    value={customPath}
                    onChange={(e) => setCustomPath(e.target.value)}
                    placeholder="Path to .aegis vault file"
                    className="flex-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-xs text-slate-100 focus:border-emerald-500 focus:outline-none"
                  />
                  <button
                    type="submit"
                    className="rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
                  >
                    Load
                  </button>
                </form>
              )}
            </div>

            {/* Unlock / Create Tabs */}
            <div className="mb-6 grid grid-cols-2 gap-2 rounded-xl border border-slate-800 bg-slate-950/60 p-1">
              <button
                type="button"
                disabled={!status.exists}
                onClick={() => {
                  setMode('unlock');
                  setError(null);
                }}
                className={`flex items-center justify-center gap-1.5 rounded-lg py-2 text-xs font-semibold transition ${
                  mode === 'unlock'
                    ? 'bg-emerald-500/20 text-emerald-300 ring-1 ring-emerald-500/40'
                    : 'text-slate-400 hover:text-slate-200 disabled:opacity-40'
                }`}
              >
                <KeyRound className="h-3.5 w-3.5" />
                Unlock Vault
              </button>
              <button
                type="button"
                onClick={() => {
                  setMode('create');
                  setError(null);
                }}
                className={`flex items-center justify-center gap-1.5 rounded-lg py-2 text-xs font-semibold transition ${
                  mode === 'create'
                    ? 'bg-emerald-500/20 text-emerald-300 ring-1 ring-emerald-500/40'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <PlusCircle className="h-3.5 w-3.5" />
                {status.exists ? 'New / Replace' : 'Create Vault'}
              </button>
            </div>

            {mode === 'unlock' && status.vault_name && (
              <div className="mb-5 flex items-center justify-between rounded-xl border border-slate-800/80 bg-slate-950/50 px-3.5 py-2.5 text-xs">
                <div>
                  <span className="font-semibold text-slate-200">{status.vault_name}</span>
                  <div className="font-mono text-[11px] text-slate-500">
                    {status.kdf?.algorithm.toUpperCase()} ({Math.round((status.kdf?.memory_cost_kib ?? 0) / 1024)} MiB) • {status.cipher}
                  </div>
                </div>
                <Cpu className="h-4 w-4 text-emerald-400" />
              </div>
            )}

            <form onSubmit={handleSubmit} className="space-y-4">
              {mode === 'create' && (
                <div>
                  <label className="mb-1.5 block text-xs font-medium text-slate-300">
                    Vault Name
                  </label>
                  <input
                    type="text"
                    required
                    value={vaultName}
                    onChange={(e) => setVaultName(e.target.value)}
                    className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-sm text-white focus:border-emerald-500 focus:outline-none"
                  />
                </div>
              )}

              <div>
                <label className="mb-1.5 block text-xs font-medium text-slate-300">
                  Master Password
                </label>
                <div className="relative">
                  <input
                    type={showPw ? 'text' : 'password'}
                    required
                    autoFocus
                    value={masterPassword}
                    onChange={(e) => setMasterPassword(e.target.value)}
                    placeholder={
                      mode === 'create'
                        ? 'Choose a strong, unique master passphrase...'
                        : 'Enter master password to decrypt vault...'
                    }
                    className="w-full rounded-xl border border-slate-700 bg-slate-950 py-2.5 pl-3.5 pr-10 font-mono text-sm text-white focus:border-emerald-500 focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPw(!showPw)}
                    className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200"
                  >
                    {showPw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>

              {mode === 'create' && (
                <>
                  {pwAnalysis && <StrengthMeter analysis={pwAnalysis} compact />}

                  <div>
                    <label className="mb-1.5 block text-xs font-medium text-slate-300">
                      Confirm Master Password
                    </label>
                    <input
                      type={showPw ? 'text' : 'password'}
                      required
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 font-mono text-sm text-white focus:border-emerald-500 focus:outline-none"
                    />
                  </div>

                  <div>
                    <label className="mb-1.5 block text-xs font-medium text-slate-300">
                      Argon2id Hardening Profile
                    </label>
                    <select
                      value={profile}
                      onChange={(e) => setProfile(e.target.value as SecurityProfile)}
                      className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-xs text-slate-200 focus:border-emerald-500 focus:outline-none"
                    >
                      <option value="standard">Standard (64 MiB RAM, 3 iterations — Recommended)</option>
                      <option value="high">High Assurance (128 MiB RAM, 4 iterations)</option>
                      <option value="interactive">Interactive (16 MiB RAM, 2 iterations — Fast)</option>
                    </select>
                  </div>

                  {status.exists && (
                    <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
                      Warning: Creating a new vault at this path will overwrite the existing{' '}
                      <span className="font-mono">{status.vault_path}</span> file (a{' '}
                      <span className="font-mono">.bak</span> backup is preserved).
                    </div>
                  )}
                </>
              )}

              {error && (
                <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-300">
                  {error}
                </div>
              )}

              <button
                type="submit"
                disabled={loading}
                className="flex w-full items-center justify-center gap-2 rounded-xl bg-emerald-500 py-3 text-sm font-semibold text-slate-950 shadow-lg shadow-emerald-500/20 transition hover:bg-emerald-400 disabled:opacity-50"
              >
                <Lock className="h-4 w-4" />
                {loading
                  ? 'Deriving Argon2id Keys...'
                  : mode === 'create'
                  ? 'Initialize Encrypted Vault'
                  : 'Decrypt & Unlock Vault'}
              </button>
            </form>
          </div>
        )}
      </div>
    </div>
  );
};
