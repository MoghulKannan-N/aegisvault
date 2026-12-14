import React, { useState } from 'react';
import {
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  Clock,
  RefreshCw,
  ShieldCheck,
  Smartphone,
} from 'lucide-react';
import { api } from '../api';
import type { VaultHealthReport } from '../types';

interface Props {
  health: VaultHealthReport | null;
  onRefresh: () => Promise<void>;
  onOpenEntry: (entryId: string) => void;
}

export const HealthDashboard: React.FC<Props> = ({ health, onRefresh, onOpenEntry }) => {
  const [rotatingId, setRotatingId] = useState<string | null>(null);

  if (!health) {
    return <div className="text-sm text-slate-400">Running security audit...</div>;
  }

  const rotateAccount = async (entryId: string) => {
    setRotatingId(entryId);
    try {
      const secret = await api.generatePassword({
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
      await api.updateEntry(entryId, { password: secret.value });
      await onRefresh();
    } finally {
      setRotatingId(null);
    }
  };

  const scoreColor =
    health.overall_score >= 85
      ? 'text-emerald-400'
      : health.overall_score >= 60
      ? 'text-amber-400'
      : 'text-rose-400';

  return (
    <div className="space-y-6">
      {/* Top Hero Score + KPIs */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="flex items-center gap-5 rounded-2xl border border-slate-800 bg-slate-900/60 p-6 lg:col-span-5">
          <div className="flex h-20 w-20 shrink-0 flex-col items-center justify-center rounded-2xl border border-slate-700 bg-slate-950">
            <span className={`text-2xl font-bold ${scoreColor}`}>{health.grade}</span>
            <span className="font-mono text-xs text-slate-400">{health.overall_score}%</span>
          </div>
          <div>
            <h2 className="text-lg font-bold text-white">Vault Security Health</h2>
            <p className="mt-1 text-xs text-slate-400 leading-relaxed">
              Eliminating reused and weak credentials prevents credential-stuffing attacks across
              your accounts.
            </p>
          </div>
        </div>

        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 lg:col-span-7">
          <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4">
            <div className="flex items-center gap-1.5 text-xs text-rose-400">
              <AlertOctagon className="h-4 w-4" />
              Reused
            </div>
            <div className="mt-2 font-mono text-2xl font-bold text-white">
              {health.reused_entries_count}
            </div>
            <div className="text-[11px] text-slate-500">
              {health.reused_groups.length} duplicate group(s)
            </div>
          </div>

          <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4">
            <div className="flex items-center gap-1.5 text-xs text-amber-400">
              <AlertTriangle className="h-4 w-4" />
              Weak
            </div>
            <div className="mt-2 font-mono text-2xl font-bold text-white">
              {health.weak_entries.length}
            </div>
            <div className="text-[11px] text-slate-500">Below 55-bit entropy</div>
          </div>

          <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4">
            <div className="flex items-center gap-1.5 text-xs text-sky-400">
              <Clock className="h-4 w-4" />
              Stale
            </div>
            <div className="mt-2 font-mono text-2xl font-bold text-white">
              {health.stale_entries.length}
            </div>
            <div className="text-[11px] text-slate-500">Exceeds rotation age</div>
          </div>

          <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4">
            <div className="flex items-center gap-1.5 text-xs text-emerald-400">
              <Smartphone className="h-4 w-4" />
              2FA Enabled
            </div>
            <div className="mt-2 font-mono text-2xl font-bold text-white">
              {health.totp_enabled_count}
            </div>
            <div className="text-[11px] text-slate-500">of {health.total_entries} entries</div>
          </div>
        </div>
      </div>

      {/* Zero Issues Healthy Banner */}
      {health.reused_groups.length === 0 &&
        health.weak_entries.length === 0 &&
        health.stale_entries.length === 0 && (
          <div className="flex items-center gap-3 rounded-2xl border border-emerald-500/30 bg-emerald-500/10 p-5 text-emerald-200">
            <CheckCircle2 className="h-6 w-6 shrink-0 text-emerald-400" />
            <div>
              <div className="text-sm font-semibold">Zero Security Issues Detected</div>
              <div className="text-xs text-emerald-300/80">
                Every password in your encrypted vault is unique, high-entropy, and recently rotated.
              </div>
            </div>
          </div>
        )}

      {/* Reused Passwords Section */}
      {health.reused_groups.length > 0 && (
        <div className="rounded-2xl border border-rose-500/30 bg-slate-900/60 p-5 space-y-4">
          <div className="flex items-center gap-2">
            <AlertOctagon className="h-5 w-5 text-rose-400" />
            <h3 className="text-base font-semibold text-white">
              Reused Passwords Detected ({health.reused_groups.length} cluster
              {health.reused_groups.length > 1 ? 's' : ''})
            </h3>
          </div>
          <p className="text-xs text-slate-400">
            If any one of these services suffers a data breach, attackers can compromise all accounts
            sharing the same password. Rotate each account to a unique random password below.
          </p>

          <div className="space-y-3">
            {health.reused_groups.map((group) => (
              <div
                key={group.fingerprint_id}
                className="rounded-xl border border-slate-800 bg-slate-950/70 p-4"
              >
                <div className="mb-3 flex items-center justify-between text-xs">
                  <span className="font-mono text-slate-400">
                    Cluster #{group.fingerprint_id.slice(0, 8)} • {group.count} accounts sharing 1
                    password
                  </span>
                  <span className="rounded-full bg-rose-500/20 px-2.5 py-0.5 text-[11px] font-semibold uppercase text-rose-300">
                    {group.risk_level} risk
                  </span>
                </div>
                <div className="space-y-2">
                  {group.entry_ids.map((id, idx) => (
                    <div
                      key={id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800/80 bg-slate-900/60 px-3 py-2"
                    >
                      <button
                        type="button"
                        onClick={() => onOpenEntry(id)}
                        className="text-xs font-medium text-slate-200 hover:text-emerald-300 hover:underline"
                      >
                        {group.entry_titles[idx]}
                      </button>
                      <button
                        type="button"
                        disabled={rotatingId === id}
                        onClick={() => void rotateAccount(id)}
                        className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500/20 px-3 py-1 text-xs font-semibold text-emerald-300 ring-1 ring-emerald-500/40 hover:bg-emerald-500/30 disabled:opacity-50"
                      >
                        <RefreshCw
                          className={`h-3 w-3 ${rotatingId === id ? 'animate-spin' : ''}`}
                        />
                        Rotate to Unique Password
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Weak Passwords Section */}
      {health.weak_entries.length > 0 && (
        <div className="rounded-2xl border border-amber-500/30 bg-slate-900/60 p-5 space-y-3">
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-5 w-5 text-amber-400" />
            <h3 className="text-base font-semibold text-white">
              Weak Passwords ({health.weak_entries.length})
            </h3>
          </div>
          <div className="space-y-2">
            {health.weak_entries.map((item) => (
              <div
                key={item.entry_id}
                className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-950/70 px-4 py-3"
              >
                <div>
                  <button
                    type="button"
                    onClick={() => onOpenEntry(item.entry_id)}
                    className="text-sm font-semibold text-white hover:text-emerald-300 hover:underline"
                  >
                    {item.title}
                  </button>
                  <div className="mt-0.5 text-xs text-slate-400">
                    {item.label} ({item.entropy_bits} bits)
                    {item.warnings[0] ? ` • ${item.warnings[0]}` : ''}
                  </div>
                </div>
                <button
                  type="button"
                  disabled={rotatingId === item.entry_id}
                  onClick={() => void rotateAccount(item.entry_id)}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-amber-500/20 px-3 py-1.5 text-xs font-semibold text-amber-200 ring-1 ring-amber-500/40 hover:bg-amber-500/30 disabled:opacity-50"
                >
                  <ShieldCheck className="h-3.5 w-3.5" />
                  Upgrade to 22-Char Strong
                </button>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Stale Passwords Section */}
      {health.stale_entries.length > 0 && (
        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
          <div className="flex items-center gap-2">
            <Clock className="h-5 w-5 text-sky-400" />
            <h3 className="text-base font-semibold text-white">
              Stale Passwords ({health.stale_entries.length})
            </h3>
          </div>
          <div className="space-y-2">
            {health.stale_entries.map((item) => (
              <div
                key={item.entry_id}
                className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-950/70 px-4 py-3"
              >
                <div>
                  <button
                    type="button"
                    onClick={() => onOpenEntry(item.entry_id)}
                    className="text-sm font-semibold text-white hover:text-emerald-300"
                  >
                    {item.title}
                  </button>
                  <div className="text-xs text-slate-400">Last rotated {item.days_old} days ago</div>
                </div>
                <button
                  type="button"
                  disabled={rotatingId === item.entry_id}
                  onClick={() => void rotateAccount(item.entry_id)}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  Rotate Now
                </button>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
