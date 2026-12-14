import React from 'react';

interface Props {
  value: string;
  masked?: boolean;
  className?: string;
}

export const ColorizedSecret: React.FC<Props> = ({ value, masked = false, className = '' }) => {
  if (!value) {
    return <span className="text-slate-500 italic">No password set</span>;
  }

  if (masked) {
    return (
      <span className={`font-mono tracking-widest text-slate-400 select-none ${className}`}>
        {'•'.repeat(Math.min(20, Math.max(10, value.length)))}
      </span>
    );
  }

  return (
    <span className={`font-mono break-all ${className}`}>
      {Array.from(value).map((ch, idx) => {
        if (/[0-9]/.test(ch)) {
          return (
            <span key={idx} className="text-sky-400">
              {ch}
            </span>
          );
        }
        if (/[^A-Za-z0-9]/.test(ch)) {
          return (
            <span key={idx} className="text-amber-400">
              {ch}
            </span>
          );
        }
        return (
          <span key={idx} className="text-slate-100">
            {ch}
          </span>
        );
      })}
    </span>
  );
};
