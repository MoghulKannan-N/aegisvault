import React from 'react';
import { AlertTriangle, ShieldCheck, Zap } from 'lucide-react';
import type { StrengthAnalysis } from '../types';

interface Props {
  analysis: StrengthAnalysis | null;
  compact?: boolean;
}

const LABEL_COLORS: Record<StrengthAnalysis['label'], string> = {
  Critical: 'text-rose-400 bg-rose-500/15 border-rose-500/30',
  Weak: 'text-orange-400 bg-orange-500/15 border-orange-500/30',
  Fair: 'text-amber-300 bg-amber-500/15 border-amber-500/30',
  Strong: 'text-emerald-400 bg-emerald-500/15 border-emerald-500/30',
  'Very Strong': 'text-teal-300 bg-teal-500/15 border-teal-500/30',
};

const BAR_COLORS: Record<StrengthAnalysis['label'], string> = {
  Critical: 'bg-rose-500',
  Weak: 'bg-orange-500',
  Fair: 'bg-amber-400',
  Strong: 'bg-emerald-500',
  'Very Strong': 'bg-gradient-to-r from-emerald-400 to-cyan-400',
};

export const StrengthMeter: React.FC<Props> = ({ analysis, compact = false }) => {
  if (!analysis) return null;

  return (
    <div className="space-y-2.5">
      <div className="flex items-center justify-between gap-2 text-xs">
        <div className="flex items-center gap-2">
          <span
            className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 font-medium ${LABEL_COLORS[analysis.label]}`}
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            {analysis.label}
          </span>
          <span className="font-mono text-slate-400">{analysis.entropy_bits} bits</span>
        </div>
        <span className="font-mono text-slate-400">{analysis.score}/100</span>
      </div>

      <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800/90">
        <div
          className={`h-full transition-all duration-300 ${BAR_COLORS[analysis.label]}`}
          style={{ width: `${Math.max(4, analysis.score)}%` }}
        />
      </div>

      {!compact && (
        <div className="grid grid-cols-1 gap-2 pt-1 sm:grid-cols-2">
          <div className="rounded-lg border border-slate-800 bg-slate-900/60 px-3 py-2">
            <div className="flex items-center gap-1.5 text-[11px] uppercase tracking-wider text-slate-400">
              <Zap className="h-3 w-3 text-amber-400" />
              Fast GPU Hash Est.
            </div>
            <div className="mt-0.5 text-xs font-medium text-slate-200">
              {analysis.crack_time_offline_fast}
            </div>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-900/60 px-3 py-2">
            <div className="flex items-center gap-1.5 text-[11px] uppercase tracking-wider text-slate-400">
              <ShieldCheck className="h-3 w-3 text-emerald-400" />
              Argon2id Hardened Est.
            </div>
            <div className="mt-0.5 text-xs font-medium text-emerald-300">
              {analysis.crack_time_argon2id}
            </div>
          </div>
        </div>
      )}

      {analysis.warnings.length > 0 && (
        <div className="space-y-1 rounded-lg border border-amber-500/25 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
          {analysis.warnings.map((warn, idx) => (
            <div key={idx} className="flex items-start gap-1.5">
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" />
              <span>{warn}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
