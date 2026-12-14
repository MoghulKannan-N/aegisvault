import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Clock,
  Copy,
  Edit3,
  ExternalLink,
  Eye,
  EyeOff,
  History,
  KeyRound,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  Sparkles,
  Star,
  Tag,
  Trash2,
  X,
} from 'lucide-react';
import { api } from '../api';
import type {
  EntryCategory,
  StrengthAnalysis,
  TotpCodeResponse,
  VaultEntry,
  VaultEntryCreate,
  VaultHealthReport,
} from '../types';
import { ColorizedSecret } from './ColorizedSecret';
import { GeneratorStudio } from './GeneratorStudio';
import { StrengthMeter } from './StrengthMeter';

interface Props {
  entries: VaultEntry[];
  health: VaultHealthReport | null;
  categoryFilter: string;
  selectedEntryId: string | null;
  onSelectEntry: (id: string | null) => void;
  onRefresh: () => Promise<void>;
  onCopySecret: (value: string, label: string) => void;
  prefilledPassword?: string | null;
  onClearPrefilledPassword?: () => void;
}

const CATEGORY_LABELS: Record<EntryCategory, string> = {
  login: 'Login',
  developer: 'Developer / API',
  finance: 'Finance',
  work: 'Work',
  personal: 'Personal',
  secure_note: 'Secure Note',
};

const EMPTY_FORM: VaultEntryCreate = {
  title: '',
  username: '',
  password: '',
  url: '',
  category: 'login',
  tags: [],
  notes: '',
  totp_secret: '',
  favorite: false,
  custom_fields: [],
};

export const VaultWorkspace: React.FC<Props> = ({
  entries,
  health,
  categoryFilter,
  selectedEntryId,
  onSelectEntry,
  onRefresh,
  onCopySecret,
  prefilledPassword,
  onClearPrefilledPassword,
}) => {
  const [search, setSearch] = useState('');
  const [editingMode, setEditingMode] = useState<'none' | 'create' | 'edit'>('none');
  const [form, setForm] = useState<VaultEntryCreate>(EMPTY_FORM);
  const [tagsInput, setTagsInput] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [showFormPassword, setShowFormPassword] = useState(false);
  const [showGeneratorModal, setShowGeneratorModal] = useState(false);
  const [showHistory, setShowHistory] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [entryAnalysis, setEntryAnalysis] = useState<StrengthAnalysis | null>(null);
  const [totp, setTotp] = useState<TotpCodeResponse | null>(null);
  const [copiedField, setCopiedField] = useState<string | null>(null);

  // Quick lookup sets from health report
  const reusedIds = new Set(health?.reused_groups.flatMap((g) => g.entry_ids) ?? []);
  const weakIds = new Set(health?.weak_entries.map((w) => w.entry_id) ?? []);

  const filteredEntries = entries.filter((entry) => {
    if (categoryFilter === 'favorites' && !entry.favorite) return false;
    if (
      categoryFilter !== 'all' &&
      categoryFilter !== 'favorites' &&
      entry.category !== categoryFilter
    ) {
      return false;
    }
    if (!search.trim()) return true;
    const q = search.toLowerCase();
    return (
      entry.title.toLowerCase().includes(q) ||
      entry.username.toLowerCase().includes(q) ||
      entry.url.toLowerCase().includes(q) ||
      entry.tags.some((t) => t.includes(q))
    );
  });

  const selectedEntry = entries.find((e) => e.id === selectedEntryId) ?? null;

  useEffect(() => {
    if (prefilledPassword) {
      setForm({ ...EMPTY_FORM, password: prefilledPassword });
      setTagsInput('');
      setEditingMode('create');
      setShowFormPassword(true);
      onClearPrefilledPassword?.();
    }
  }, [prefilledPassword, onClearPrefilledPassword]);

  useEffect(() => {
    setShowPassword(false);
    setShowHistory(false);
    setConfirmDelete(false);
    setError(null);
    if (selectedEntry?.password) {
      void api.analyzePassword(selectedEntry.password).then(setEntryAnalysis).catch(() => {});
    } else {
      setEntryAnalysis(null);
    }
  }, [selectedEntry?.id, selectedEntry?.password]);

  // Live TOTP ticker
  useEffect(() => {
    if (!selectedEntry?.totp_secret || editingMode !== 'none') {
      setTotp(null);
      return;
    }
    let active = true;
    const fetchCode = async () => {
      try {
        const res = await api.getTotp(selectedEntry.id);
        if (active) setTotp(res);
      } catch {
        if (active) setTotp(null);
      }
    };
    void fetchCode();
    const interval = setInterval(() => {
      setTotp((prev) => {
        if (!prev) return null;
        if (prev.remaining_seconds <= 1) {
          void fetchCode();
          return prev;
        }
        return { ...prev, remaining_seconds: prev.remaining_seconds - 1 };
      });
    }, 1000);
    return () => {
      active = false;
      clearInterval(interval);
    };
  }, [selectedEntry?.id, selectedEntry?.totp_secret, editingMode]);

  const startCreate = () => {
    setForm(EMPTY_FORM);
    setTagsInput('');
    setShowFormPassword(false);
    setError(null);
    setEditingMode('create');
  };

  const startEdit = (entry: VaultEntry) => {
    setForm({
      title: entry.title,
      username: entry.username,
      password: entry.password,
      url: entry.url,
      category: entry.category,
      tags: entry.tags,
      notes: entry.notes,
      totp_secret: entry.totp_secret,
      favorite: entry.favorite,
      custom_fields: entry.custom_fields,
    });
    setTagsInput(entry.tags.join(', '));
    setShowFormPassword(false);
    setError(null);
    setEditingMode('edit');
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSaving(true);
    const parsedTags = tagsInput
      .split(',')
      .map((t) => t.trim().toLowerCase())
      .filter(Boolean);

    try {
      if (editingMode === 'create') {
        const created = await api.createEntry({ ...form, tags: parsedTags });
        await onRefresh();
        onSelectEntry(created.id);
      } else if (editingMode === 'edit' && selectedEntry) {
        await api.updateEntry(selectedEntry.id, { ...form, tags: parsedTags });
        await onRefresh();
      }
      setEditingMode('none');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save entry');
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async () => {
    if (!selectedEntry) return;
    setSaving(true);
    try {
      await api.deleteEntry(selectedEntry.id);
      onSelectEntry(null);
      setConfirmDelete(false);
      await onRefresh();
    } finally {
      setSaving(false);
    }
  };

  const handleQuickRotate = async (entry: VaultEntry) => {
    setSaving(true);
    try {
      const generated = await api.generatePassword({
        length: 22,
        uppercase: true,
        lowercase: true,
        digits: true,
        symbols: true,
        custom_symbols: '!@#$%^&*()-_=+[]{}:;,.?',
        exclude_ambiguous: true,
        require_each_selected: true,
        avoid_sequential: true,
        avoid_repeating: false,
      });
      await api.updateEntry(entry.id, { password: generated.value });
      await onRefresh();
    } finally {
      setSaving(false);
    }
  };

  const handleToggleFavorite = async (entry: VaultEntry) => {
    await api.updateEntry(entry.id, { favorite: !entry.favorite });
    await onRefresh();
  };

  const copyField = (value: string, key: string, label: string) => {
    onCopySecret(value, label);
    setCopiedField(key);
    setTimeout(() => setCopiedField(null), 1600);
  };

  return (
    <div className="grid h-full grid-cols-1 gap-5 lg:grid-cols-12">
      {/* Left Column: Search + Entry List */}
      <div className="flex flex-col rounded-2xl border border-slate-800 bg-slate-900/50 lg:col-span-5 xl:col-span-4">
        <div className="border-b border-slate-800 p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-white">
              Credentials{' '}
              <span className="ml-1 rounded-full bg-slate-800 px-2 py-0.5 font-mono text-xs text-slate-400">
                {filteredEntries.length}
              </span>
            </h2>
            <button
              type="button"
              onClick={startCreate}
              className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400"
            >
              <Plus className="h-3.5 w-3.5" />
              New Entry
            </button>
          </div>
          <div className="relative">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search title, username, URL, tags..."
              className="w-full rounded-xl border border-slate-800 bg-slate-950 py-2 pl-9 pr-3 text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/60 focus:outline-none"
            />
          </div>
        </div>

        <div className="flex-1 overflow-y-auto p-2 space-y-1 max-h-[65vh] lg:max-h-[calc(100vh-13rem)]">
          {filteredEntries.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-12 text-center px-4">
              <KeyRound className="h-8 w-8 text-slate-600 mb-2" />
              <p className="text-sm font-medium text-slate-300">No entries found</p>
              <p className="mt-1 text-xs text-slate-500">
                Add a new credential or adjust your search filter.
              </p>
            </div>
          ) : (
            filteredEntries.map((entry) => {
              const isSelected = editingMode === 'none' && selectedEntry?.id === entry.id;
              const isReused = reusedIds.has(entry.id);
              const isWeak = weakIds.has(entry.id);

              return (
                <button
                  key={entry.id}
                  type="button"
                  onClick={() => {
                    setEditingMode('none');
                    onSelectEntry(entry.id);
                  }}
                  className={`flex w-full items-center gap-3 rounded-xl px-3 py-2.5 text-left transition ${
                    isSelected
                      ? 'bg-emerald-500/15 ring-1 ring-emerald-500/40'
                      : 'hover:bg-slate-800/60'
                  }`}
                >
                  <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-slate-700/80 bg-slate-950 font-semibold text-sm text-emerald-400">
                    {entry.title.slice(0, 2).toUpperCase()}
                  </div>
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5">
                      <span className="truncate text-sm font-medium text-slate-100">
                        {entry.title}
                      </span>
                      {entry.favorite && (
                        <Star className="h-3 w-3 shrink-0 fill-amber-400 text-amber-400" />
                      )}
                    </div>
                    <div className="truncate text-xs text-slate-400">
                      {entry.username || CATEGORY_LABELS[entry.category]}
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-1">
                    {isReused && (
                      <span
                        title="Reused password detected!"
                        className="rounded-md bg-rose-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-rose-300"
                      >
                        Reused
                      </span>
                    )}
                    {!isReused && isWeak && (
                      <span
                        title="Weak password"
                        className="rounded-md bg-amber-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-amber-300"
                      >
                        Weak
                      </span>
                    )}
                  </div>
                </button>
              );
            })
          )}
        </div>
      </div>

      {/* Right Column: Detail Inspector or Create/Edit Form */}
      <div className="rounded-2xl border border-slate-800 bg-slate-900/50 p-6 lg:col-span-7 xl:col-span-8">
        {editingMode !== 'none' ? (
          <form onSubmit={handleSave} className="space-y-5">
            <div className="flex items-center justify-between border-b border-slate-800 pb-4">
              <h3 className="text-lg font-semibold text-white">
                {editingMode === 'create' ? 'Create Encrypted Credential' : 'Edit Credential'}
              </h3>
              <button
                type="button"
                onClick={() => setEditingMode('none')}
                className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label className="mb-1.5 block text-xs font-medium text-slate-300">Title *</label>
                <input
                  type="text"
                  required
                  value={form.title}
                  onChange={(e) => setForm({ ...form, title: e.target.value })}
                  placeholder="e.g., GitHub Enterprise"
                  className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-white focus:border-emerald-500 focus:outline-none"
                />
              </div>
              <div>
                <label className="mb-1.5 block text-xs font-medium text-slate-300">Category</label>
                <select
                  value={form.category}
                  onChange={(e) =>
                    setForm({ ...form, category: e.target.value as EntryCategory })
                  }
                  className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-white focus:border-emerald-500 focus:outline-none"
                >
                  {Object.entries(CATEGORY_LABELS).map(([k, v]) => (
                    <option key={k} value={k}>
                      {v}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label className="mb-1.5 block text-xs font-medium text-slate-300">
                  Username / Email
                </label>
                <input
                  type="text"
                  value={form.username}
                  onChange={(e) => setForm({ ...form, username: e.target.value })}
                  placeholder="alice@example.com"
                  className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-white focus:border-emerald-500 focus:outline-none"
                />
              </div>
              <div>
                <label className="mb-1.5 block text-xs font-medium text-slate-300">
                  Website URL
                </label>
                <input
                  type="text"
                  value={form.url}
                  onChange={(e) => setForm({ ...form, url: e.target.value })}
                  placeholder="https://github.com"
                  className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-white focus:border-emerald-500 focus:outline-none"
                />
              </div>
            </div>

            <div>
              <div className="mb-1.5 flex items-center justify-between">
                <label className="text-xs font-medium text-slate-300">Password / Secret</label>
                <button
                  type="button"
                  onClick={() => setShowGeneratorModal(true)}
                  className="inline-flex items-center gap-1 text-xs font-medium text-emerald-400 hover:text-emerald-300"
                >
                  <Sparkles className="h-3.5 w-3.5" />
                  Open Password Generator
                </button>
              </div>
              <div className="relative">
                <input
                  type={showFormPassword ? 'text' : 'password'}
                  value={form.password}
                  onChange={(e) => setForm({ ...form, password: e.target.value })}
                  placeholder="Enter or generate a strong password..."
                  className="w-full rounded-xl border border-slate-700 bg-slate-950 py-2.5 pl-3.5 pr-10 font-mono text-sm text-white focus:border-emerald-500 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() => setShowFormPassword(!showFormPassword)}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200"
                >
                  {showFormPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label className="mb-1.5 block text-xs font-medium text-slate-300">
                  TOTP 2FA Secret (Base32 or otpauth:// URI)
                </label>
                <input
                  type="text"
                  value={form.totp_secret}
                  onChange={(e) => setForm({ ...form, totp_secret: e.target.value })}
                  placeholder="Optional: JBSWY3DPEHPK3PXP"
                  className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2 font-mono text-xs text-white focus:border-emerald-500 focus:outline-none"
                />
              </div>
              <div>
                <label className="mb-1.5 block text-xs font-medium text-slate-300">
                  Tags (comma-separated)
                </label>
                <input
                  type="text"
                  value={tagsInput}
                  onChange={(e) => setTagsInput(e.target.value)}
                  placeholder="prod, ssh, cloud"
                  className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-white focus:border-emerald-500 focus:outline-none"
                />
              </div>
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-300">Secure Notes</label>
              <textarea
                rows={3}
                value={form.notes}
                onChange={(e) => setForm({ ...form, notes: e.target.value })}
                placeholder="Recovery codes, account metadata, or security questions..."
                className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-white focus:border-emerald-500 focus:outline-none"
              />
            </div>

            <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={form.favorite}
                onChange={(e) => setForm({ ...form, favorite: e.target.checked })}
                className="h-4 w-4 rounded accent-emerald-500"
              />
              Pin as Favorite
            </label>

            {error && (
              <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-3.5 py-2 text-xs text-rose-300">
                {error}
              </div>
            )}

            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setEditingMode('none')}
                className="rounded-xl border border-slate-700 bg-slate-900 px-4 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={saving}
                className="rounded-xl bg-emerald-500 px-5 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-50"
              >
                {saving ? 'Encrypting...' : 'Encrypt & Save'}
              </button>
            </div>
          </form>
        ) : !selectedEntry ? (
          <div className="flex h-full min-h-[380px] flex-col items-center justify-center text-center">
            <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-2xl border border-slate-800 bg-slate-950">
              <KeyRound className="h-6 w-6 text-emerald-400" />
            </div>
            <h3 className="text-base font-semibold text-white">Select a credential</h3>
            <p className="mt-1 max-w-sm text-xs text-slate-400">
              Choose an entry on the left to inspect its AES-256-GCM encrypted fields, copy secrets
              with auto-clear, or view live TOTP 2FA codes.
            </p>
          </div>
        ) : (
          <div className="space-y-6">
            {/* Entry Header */}
            <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-4">
              <div className="flex items-center gap-3.5">
                <div className="flex h-12 w-12 items-center justify-center rounded-2xl border border-emerald-500/30 bg-emerald-500/10 text-base font-bold text-emerald-300">
                  {selectedEntry.title.slice(0, 2).toUpperCase()}
                </div>
                <div>
                  <div className="flex items-center gap-2">
                    <h2 className="text-xl font-bold text-white">{selectedEntry.title}</h2>
                    <button
                      type="button"
                      onClick={() => void handleToggleFavorite(selectedEntry)}
                      title="Toggle Favorite"
                      className="text-slate-500 hover:text-amber-400"
                    >
                      <Star
                        className={`h-4 w-4 ${
                          selectedEntry.favorite ? 'fill-amber-400 text-amber-400' : ''
                        }`}
                      />
                    </button>
                  </div>
                  <div className="mt-0.5 flex items-center gap-2 text-xs text-slate-400">
                    <span className="rounded-md bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300">
                      {CATEGORY_LABELS[selectedEntry.category]}
                    </span>
                    {selectedEntry.url && (
                      <a
                        href={
                          selectedEntry.url.startsWith('http')
                            ? selectedEntry.url
                            : `https://${selectedEntry.url}`
                        }
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center gap-1 text-emerald-400 hover:underline"
                      >
                        {selectedEntry.url}
                        <ExternalLink className="h-3 w-3" />
                      </a>
                    )}
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => startEdit(selectedEntry)}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
                >
                  <Edit3 className="h-3.5 w-3.5" />
                  Edit
                </button>
                {confirmDelete ? (
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => void handleDelete()}
                      className="rounded-xl bg-rose-500 px-3 py-1.5 text-xs font-semibold text-white hover:bg-rose-400"
                    >
                      Confirm Delete
                    </button>
                    <button
                      type="button"
                      onClick={() => setConfirmDelete(false)}
                      className="rounded-xl border border-slate-700 px-2.5 py-1.5 text-xs text-slate-300"
                    >
                      Cancel
                    </button>
                  </div>
                ) : (
                  <button
                    type="button"
                    onClick={() => setConfirmDelete(true)}
                    className="inline-flex items-center gap-1.5 rounded-xl border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-300 hover:bg-rose-500/20"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    Delete
                  </button>
                )}
              </div>
            </div>

            {/* Security Alert Banner if Reused or Weak */}
            {(reusedIds.has(selectedEntry.id) || weakIds.has(selectedEntry.id)) && (
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-rose-500/30 bg-rose-500/10 px-4 py-3">
                <div className="flex items-center gap-2.5 text-xs text-rose-200">
                  {reusedIds.has(selectedEntry.id) ? (
                    <ShieldAlert className="h-4 w-4 shrink-0 text-rose-400" />
                  ) : (
                    <AlertTriangle className="h-4 w-4 shrink-0 text-amber-400" />
                  )}
                  <span>
                    {reusedIds.has(selectedEntry.id)
                      ? 'Password Reuse Risk: This password is used on multiple accounts.'
                      : 'Weak Password: Low entropy or predictable pattern detected.'}
                  </span>
                </div>
                <button
                  type="button"
                  disabled={saving}
                  onClick={() => void handleQuickRotate(selectedEntry)}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-rose-500 px-3 py-1.5 text-xs font-semibold text-white hover:bg-rose-400 disabled:opacity-50"
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  Generate Unique Password
                </button>
              </div>
            )}

            {/* Credential Fields */}
            <div className="space-y-3">
              {selectedEntry.username && (
                <div className="flex items-center justify-between rounded-xl border border-slate-800 bg-slate-950/70 px-4 py-3">
                  <div>
                    <div className="text-[11px] uppercase tracking-wider text-slate-500">
                      Username / Email
                    </div>
                    <div className="mt-0.5 text-sm font-medium text-slate-100">
                      {selectedEntry.username}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => copyField(selectedEntry.username, 'user', 'Username')}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-800 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-300 hover:border-slate-700"
                  >
                    {copiedField === 'user' ? (
                      <Check className="h-3.5 w-3.5 text-emerald-400" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                    Copy
                  </button>
                </div>
              )}

              <div className="rounded-xl border border-slate-800 bg-slate-950/70 px-4 py-3 space-y-3">
                <div className="flex items-center justify-between gap-3">
                  <div className="min-w-0 flex-1">
                    <div className="text-[11px] uppercase tracking-wider text-slate-500">
                      Password
                    </div>
                    <div className="mt-1">
                      <ColorizedSecret
                        value={selectedEntry.password}
                        masked={!showPassword}
                        className="text-sm"
                      />
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => setShowPassword(!showPassword)}
                      className="rounded-lg border border-slate-800 bg-slate-900 p-2 text-slate-300 hover:border-slate-700"
                      title={showPassword ? 'Hide' : 'Reveal'}
                    >
                      {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </button>
                    {selectedEntry.password && (
                      <button
                        type="button"
                        onClick={() => copyField(selectedEntry.password, 'pw', 'Password')}
                        className="inline-flex items-center gap-1 rounded-lg border border-slate-800 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-300 hover:border-slate-700"
                      >
                        {copiedField === 'pw' ? (
                          <Check className="h-3.5 w-3.5 text-emerald-400" />
                        ) : (
                          <Copy className="h-3.5 w-3.5" />
                        )}
                        Copy
                      </button>
                    )}
                  </div>
                </div>
                {entryAnalysis && <StrengthMeter analysis={entryAnalysis} compact />}
              </div>

              {/* Live TOTP 2FA */}
              {totp && (
                <div className="flex items-center justify-between rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-3">
                  <div>
                    <div className="text-[11px] uppercase tracking-wider text-emerald-300">
                      One-Time Password (TOTP 2FA)
                    </div>
                    <div className="mt-0.5 font-mono text-2xl font-bold tracking-widest text-white">
                      {totp.code.slice(0, 3)} {totp.code.slice(3)}
                    </div>
                  </div>
                  <div className="flex items-center gap-3">
                    <div className="flex items-center gap-1.5 font-mono text-xs text-emerald-300">
                      <Clock className="h-3.5 w-3.5" />
                      {totp.remaining_seconds}s
                    </div>
                    <button
                      type="button"
                      onClick={() => copyField(totp.code, 'totp', 'TOTP Code')}
                      className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/40 bg-slate-950/60 px-2.5 py-1.5 text-xs text-emerald-200 hover:bg-slate-900"
                    >
                      {copiedField === 'totp' ? (
                        <Check className="h-3.5 w-3.5" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                      Copy
                    </button>
                  </div>
                </div>
              )}

              {/* Tags */}
              {selectedEntry.tags.length > 0 && (
                <div className="flex flex-wrap items-center gap-1.5 pt-1">
                  <Tag className="h-3.5 w-3.5 text-slate-500" />
                  {selectedEntry.tags.map((tag) => (
                    <span
                      key={tag}
                      className="rounded-full border border-slate-700 bg-slate-950 px-2.5 py-0.5 text-xs text-slate-300"
                    >
                      #{tag}
                    </span>
                  ))}
                </div>
              )}

              {/* Notes */}
              {selectedEntry.notes && (
                <div className="rounded-xl border border-slate-800 bg-slate-950/60 px-4 py-3">
                  <div className="text-[11px] uppercase tracking-wider text-slate-500 mb-1">
                    Encrypted Notes
                  </div>
                  <p className="whitespace-pre-wrap text-xs text-slate-300 leading-relaxed">
                    {selectedEntry.notes}
                  </p>
                </div>
              )}

              {/* Password History */}
              {selectedEntry.password_history.length > 0 && (
                <div className="rounded-xl border border-slate-800 bg-slate-950/40 px-4 py-3">
                  <button
                    type="button"
                    onClick={() => setShowHistory(!showHistory)}
                    className="flex w-full items-center justify-between text-xs font-medium text-slate-300"
                  >
                    <span className="inline-flex items-center gap-1.5">
                      <History className="h-3.5 w-3.5 text-slate-400" />
                      Password History ({selectedEntry.password_history.length})
                    </span>
                    <span className="text-slate-500">{showHistory ? 'Hide' : 'Show'}</span>
                  </button>
                  {showHistory && (
                    <div className="mt-3 space-y-2 border-t border-slate-800 pt-2">
                      {selectedEntry.password_history.map((item, idx) => (
                        <div
                          key={idx}
                          className="flex items-center justify-between text-xs text-slate-400"
                        >
                          <ColorizedSecret value={item.password} masked={!showPassword} />
                          <span className="font-mono text-[11px] text-slate-500">
                            {new Date(item.changed_at).toLocaleDateString()}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>

            <div className="flex flex-wrap justify-between gap-2 border-t border-slate-800 pt-3 text-[11px] text-slate-500">
              <span>Password updated: {new Date(selectedEntry.password_updated_at).toLocaleString()}</span>
              <span className="font-mono">ID: {selectedEntry.id}</span>
            </div>
          </div>
        )}
      </div>

      {/* Inline Password Generator Modal */}
      {showGeneratorModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-sm">
          <div className="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-3xl border border-slate-700 bg-slate-900 p-6 shadow-2xl">
            <div className="mb-4 flex items-center justify-between">
              <h3 className="text-base font-semibold text-white">Generate Strong Password</h3>
              <button
                type="button"
                onClick={() => setShowGeneratorModal(false)}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <GeneratorStudio
              compact
              useSecretLabel="Use This Password"
              onUseSecret={(val) => {
                setForm({ ...form, password: val });
                setShowFormPassword(true);
                setShowGeneratorModal(false);
              }}
            />
          </div>
        </div>
      )}
    </div>
  );
};
