import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  Briefcase,
  Check,
  Code2,
  CreditCard,
  FileLock2,
  FolderKey,
  KeyRound,
  Lock,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Star,
  User,
} from 'lucide-react';
import { api, setOnUnauthorized } from './api';
import { GeneratorStudio } from './components/GeneratorStudio';
import { HealthDashboard } from './components/HealthDashboard';
import { SettingsPanel } from './components/SettingsPanel';
import { VaultGate } from './components/VaultGate';
import { VaultWorkspace } from './components/VaultWorkspace';
import type { VaultEntry, VaultHealthReport, VaultStatus } from './types';

type ActiveTab = 'vault' | 'generator' | 'health' | 'settings';

export function App() {
  const [status, setStatus] = useState<VaultStatus | null>(null);
  const [entries, setEntries] = useState<VaultEntry[]>([]);
  const [health, setHealth] = useState<VaultHealthReport | null>(null);
  const [activeTab, setActiveTab] = useState<ActiveTab>('vault');
  const [categoryFilter, setCategoryFilter] = useState<string>('all');
  const [selectedEntryId, setSelectedEntryId] = useState<string | null>(null);
  const [prefilledPassword, setPrefilledPassword] = useState<string | null>(null);

  const [clipboardNotice, setClipboardNotice] = useState<{
    label: string;
    secondsLeft: number;
  } | null>(null);
  const clipboardTimerRef = useRef<number | null>(null);

  const refreshStatus = useCallback(async () => {
    const s = await api.getStatus();
    setStatus(s);
    return s;
  }, []);

  const refreshVaultData = useCallback(async () => {
    const [s, e, h] = await Promise.all([
      api.getStatus(),
      api.listEntries(),
      api.getHealthReport(),
    ]);
    setStatus(s);
    setEntries(e);
    setHealth(h);
  }, []);

  useEffect(() => {
    setOnUnauthorized(() => {
      setEntries([]);
      setHealth(null);
      void refreshStatus();
    });
    void refreshStatus();
  }, [refreshStatus]);

  // Periodically check session status for idle auto-lock
  useEffect(() => {
    if (!status?.unlocked) return;
    const id = window.setInterval(() => {
      void api.getStatus().then((s) => {
        setStatus(s);
        if (!s.unlocked) {
          setEntries([]);
          setHealth(null);
        }
      });
    }, 15000);
    return () => window.clearInterval(id);
  }, [status?.unlocked]);

  const handleCopySecret = useCallback(
    async (value: string, label = 'Secret') => {
      await navigator.clipboard.writeText(value);
      const clearSecs = status?.settings?.clipboard_clear_seconds ?? 20;
      if (clipboardTimerRef.current) {
        window.clearInterval(clipboardTimerRef.current);
      }
      setClipboardNotice({ label, secondsLeft: clearSecs });
      clipboardTimerRef.current = window.setInterval(() => {
        setClipboardNotice((prev) => {
          if (!prev) return null;
          if (prev.secondsLeft <= 1) {
            if (clipboardTimerRef.current) {
              window.clearInterval(clipboardTimerRef.current);
            }
            void navigator.clipboard.writeText('').catch(() => {});
            return null;
          }
          return { ...prev, secondsLeft: prev.secondsLeft - 1 };
        });
      }, 1000);
    },
    [status?.settings?.clipboard_clear_seconds]
  );

  const handleLock = async () => {
    await api.lockVault();
    setEntries([]);
    setHealth(null);
    setSelectedEntryId(null);
    await refreshStatus();
  };

  if (!status) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-950 text-sm text-slate-400">
        Initializing AegisVault...
      </div>
    );
  }

  if (!status.unlocked) {
    return (
      <VaultGate
        status={status}
        onUnlocked={async () => {
          await refreshVaultData();
        }}
        onStatusRefresh={async () => {
          await refreshStatus();
        }}
      />
    );
  }

  const issueCount =
    (health?.reused_entries_count ?? 0) + (health?.weak_entries.length ?? 0);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col md:flex-row">
      {/* Sidebar */}
      <aside className="w-full shrink-0 border-b border-slate-800/90 bg-slate-900/50 md:w-64 md:border-b-0 md:border-r flex flex-col">
        <div className="flex items-center justify-between border-b border-slate-800/80 px-5 py-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-emerald-500/30 bg-emerald-500/15">
              <ShieldCheck className="h-5 w-5 text-emerald-400" />
            </div>
            <div>
              <div className="text-sm font-bold text-white leading-tight">AegisVault</div>
              <div className="text-[11px] text-slate-400 truncate max-w-[130px]">
                {status.vault_name}
              </div>
            </div>
          </div>
          <button
            type="button"
            onClick={() => void handleLock()}
            title="Lock Vault Now"
            className="rounded-lg border border-slate-700 bg-slate-900 p-2 text-slate-300 hover:border-rose-500/40 hover:text-rose-300"
          >
            <Lock className="h-4 w-4" />
          </button>
        </div>

        <nav className="flex-1 space-y-6 p-3 overflow-y-auto">
          <div className="space-y-1">
            <div className="px-3 pb-1 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
              Workspace
            </div>
            <button
              type="button"
              onClick={() => {
                setActiveTab('vault');
                setCategoryFilter('all');
              }}
              className={`flex w-full items-center justify-between rounded-xl px-3 py-2 text-xs font-medium transition ${
                activeTab === 'vault' && categoryFilter === 'all'
                  ? 'bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/30'
                  : 'text-slate-300 hover:bg-slate-800/60'
              }`}
            >
              <span className="flex items-center gap-2.5">
                <FolderKey className="h-4 w-4" />
                All Items
              </span>
              <span className="font-mono text-[11px] text-slate-400">{entries.length}</span>
            </button>

            <button
              type="button"
              onClick={() => {
                setActiveTab('vault');
                setCategoryFilter('favorites');
              }}
              className={`flex w-full items-center justify-between rounded-xl px-3 py-2 text-xs font-medium transition ${
                activeTab === 'vault' && categoryFilter === 'favorites'
                  ? 'bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/30'
                  : 'text-slate-300 hover:bg-slate-800/60'
              }`}
            >
              <span className="flex items-center gap-2.5">
                <Star className="h-4 w-4 text-amber-400" />
                Favorites
              </span>
              <span className="font-mono text-[11px] text-slate-400">
                {entries.filter((e) => e.favorite).length}
              </span>
            </button>

            <button
              type="button"
              onClick={() => setActiveTab('generator')}
              className={`flex w-full items-center gap-2.5 rounded-xl px-3 py-2 text-xs font-medium transition ${
                activeTab === 'generator'
                  ? 'bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/30'
                  : 'text-slate-300 hover:bg-slate-800/60'
              }`}
            >
              <Sparkles className="h-4 w-4 text-emerald-400" />
              Password Studio
            </button>

            <button
              type="button"
              onClick={() => setActiveTab('health')}
              className={`flex w-full items-center justify-between rounded-xl px-3 py-2 text-xs font-medium transition ${
                activeTab === 'health'
                  ? 'bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/30'
                  : 'text-slate-300 hover:bg-slate-800/60'
              }`}
            >
              <span className="flex items-center gap-2.5">
                {issueCount > 0 ? (
                  <ShieldAlert className="h-4 w-4 text-rose-400" />
                ) : (
                  <Activity className="h-4 w-4 text-emerald-400" />
                )}
                Security Health
              </span>
              {issueCount > 0 && (
                <span className="rounded-full bg-rose-500/20 px-2 py-0.5 font-mono text-[10px] font-bold text-rose-300">
                  {issueCount}
                </span>
              )}
            </button>

            <button
              type="button"
              onClick={() => setActiveTab('settings')}
              className={`flex w-full items-center gap-2.5 rounded-xl px-3 py-2 text-xs font-medium transition ${
                activeTab === 'settings'
                  ? 'bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/30'
                  : 'text-slate-300 hover:bg-slate-800/60'
              }`}
            >
              <Settings className="h-4 w-4" />
              Vault Settings
            </button>
          </div>

          {/* Categories */}
          <div className="space-y-1">
            <div className="px-3 pb-1 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
              Categories
            </div>
            {[
              { id: 'login', label: 'Logins', icon: KeyRound },
              { id: 'developer', label: 'Developer / API', icon: Code2 },
              { id: 'finance', label: 'Finance', icon: CreditCard },
              { id: 'work', label: 'Work', icon: Briefcase },
              { id: 'personal', label: 'Personal', icon: User },
              { id: 'secure_note', label: 'Secure Notes', icon: FileLock2 },
            ].map(({ id, label, icon: Icon }) => (
              <button
                key={id}
                type="button"
                onClick={() => {
                  setActiveTab('vault');
                  setCategoryFilter(id);
                }}
                className={`flex w-full items-center justify-between rounded-xl px-3 py-1.5 text-xs transition ${
                  activeTab === 'vault' && categoryFilter === id
                    ? 'bg-slate-800 text-white font-medium'
                    : 'text-slate-400 hover:bg-slate-800/50 hover:text-slate-200'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <Icon className="h-3.5 w-3.5" />
                  {label}
                </span>
                <span className="font-mono text-[11px] text-slate-500">
                  {entries.filter((e) => e.category === id).length}
                </span>
              </button>
            ))}
          </div>
        </nav>

        <div className="border-t border-slate-800/80 p-3 text-[11px] text-slate-500">
          <div className="flex items-center justify-between">
            <span className="inline-flex items-center gap-1.5 text-emerald-400">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-400 animate-pulse" />
              AES-256-GCM Active
            </span>
            <button
              type="button"
              onClick={() => void handleLock()}
              className="text-slate-400 hover:text-white underline"
            >
              Lock
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 p-5 sm:p-7 overflow-y-auto">
        {activeTab === 'vault' && (
          <VaultWorkspace
            entries={entries}
            health={health}
            categoryFilter={categoryFilter}
            selectedEntryId={selectedEntryId}
            onSelectEntry={setSelectedEntryId}
            onRefresh={refreshVaultData}
            onCopySecret={handleCopySecret}
            prefilledPassword={prefilledPassword}
            onClearPrefilledPassword={() => setPrefilledPassword(null)}
          />
        )}

        {activeTab === 'generator' && (
          <div className="mx-auto max-w-4xl space-y-4">
            <div>
              <h1 className="text-xl font-bold text-white">Password & Passphrase Studio</h1>
              <p className="text-xs text-slate-400 mt-1">
                Generate high-entropy credentials using OS CSPRNG without modulo bias.
              </p>
            </div>
            <GeneratorStudio
              onCopySecret={(secret) => void handleCopySecret(secret, 'Generated secret')}
              onUseSecret={(secret) => {
                setPrefilledPassword(secret);
                setActiveTab('vault');
              }}
            />
          </div>
        )}

        {activeTab === 'health' && (
          <div className="mx-auto max-w-5xl">
            <HealthDashboard
              health={health}
              onRefresh={refreshVaultData}
              onOpenEntry={(id) => {
                setSelectedEntryId(id);
                setCategoryFilter('all');
                setActiveTab('vault');
              }}
            />
          </div>
        )}

        {activeTab === 'settings' && (
          <div className="mx-auto max-w-5xl">
            <SettingsPanel status={status} onRefresh={refreshVaultData} />
          </div>
        )}
      </main>

      {/* Clipboard Auto-Clear Toast */}
      {clipboardNotice && (
        <div className="fixed bottom-5 right-5 z-50 flex items-center gap-3 rounded-2xl border border-emerald-500/40 bg-slate-900/95 px-4 py-3 shadow-2xl backdrop-blur">
          <Check className="h-4 w-4 text-emerald-400" />
          <div className="text-xs">
            <div className="font-semibold text-white">{clipboardNotice.label} copied</div>
            <div className="text-slate-400">
              Auto-clearing clipboard in{' '}
              <span className="font-mono text-emerald-300">{clipboardNotice.secondsLeft}s</span>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default App;
