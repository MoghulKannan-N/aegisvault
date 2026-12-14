import React, { useCallback, useEffect, useState } from 'react';
import {
  Check,
  Copy,
  KeyRound,
  RefreshCw,
  Shield,
  Sliders,
  Sparkles,
  Terminal,
  Hash,
} from 'lucide-react';
import { api } from '../api';
import type {
  GeneratedSecret,
  GeneratorMode,
  PassphraseOptions,
  PasswordOptions,
  PinOptions,
  TokenOptions,
} from '../types';
import { ColorizedSecret } from './ColorizedSecret';
import { StrengthMeter } from './StrengthMeter';

interface Props {
  onUseSecret?: (secret: string) => void;
  useSecretLabel?: string;
  onCopySecret?: (secret: string) => void;
  compact?: boolean;
}

const DEFAULT_PW_OPTS: PasswordOptions = {
  length: 20,
  uppercase: true,
  lowercase: true,
  digits: true,
  symbols: true,
  custom_symbols: '!@#$%^&*()-_=+[]{}:;,.?',
  exclude_ambiguous: false,
  require_each_selected: true,
  avoid_sequential: false,
  avoid_repeating: false,
};

const DEFAULT_PP_OPTS: PassphraseOptions = {
  word_count: 5,
  separator: '-',
  capitalize: 'title',
  include_number: true,
  include_symbol: false,
};

const DEFAULT_TOKEN_OPTS: TokenOptions = {
  format: 'base64url',
  byte_length: 32,
};

const DEFAULT_PIN_OPTS: PinOptions = {
  length: 6,
  avoid_repeating: true,
  avoid_sequential: true,
};

export const GeneratorStudio: React.FC<Props> = ({
  onUseSecret,
  useSecretLabel = 'Save to Vault',
  onCopySecret,
  compact = false,
}) => {
  const [mode, setMode] = useState<GeneratorMode>('password');
  const [pwOpts, setPwOpts] = useState<PasswordOptions>(DEFAULT_PW_OPTS);
  const [ppOpts, setPpOpts] = useState<PassphraseOptions>(DEFAULT_PP_OPTS);
  const [tokenOpts, setTokenOpts] = useState<TokenOptions>(DEFAULT_TOKEN_OPTS);
  const [pinOpts, setPinOpts] = useState<PinOptions>(DEFAULT_PIN_OPTS);
  const [result, setResult] = useState<GeneratedSecret | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const generate = useCallback(async () => {
    setError(null);
    try {
      let res: GeneratedSecret;
      if (mode === 'password') {
        res = await api.generatePassword(pwOpts);
      } else if (mode === 'passphrase') {
        res = await api.generatePassphrase(ppOpts);
      } else if (mode === 'token') {
        res = await api.generateToken(tokenOpts);
      } else {
        res = await api.generatePin(pinOpts);
      }
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Generation failed');
    }
  }, [mode, pwOpts, ppOpts, tokenOpts, pinOpts]);

  useEffect(() => {
    void generate();
  }, [generate]);

  const handleCopy = async () => {
    if (!result) return;
    if (onCopySecret) {
      onCopySecret(result.value);
    } else {
      await navigator.clipboard.writeText(result.value);
    }
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const applyPreset = (preset: 'max' | 'web' | 'memorable' | 'api') => {
    if (preset === 'max') {
      setMode('password');
      setPwOpts({
        ...DEFAULT_PW_OPTS,
        length: 28,
        exclude_ambiguous: true,
        avoid_sequential: true,
        avoid_repeating: true,
      });
    } else if (preset === 'web') {
      setMode('password');
      setPwOpts({ ...DEFAULT_PW_OPTS, length: 18 });
    } else if (preset === 'memorable') {
      setMode('passphrase');
      setPpOpts({
        word_count: 5,
        separator: '-',
        capitalize: 'title',
        include_number: true,
        include_symbol: true,
      });
    } else {
      setMode('token');
      setTokenOpts({ format: 'base64url', byte_length: 32 });
    }
  };

  return (
    <div className="space-y-5">
      {/* Mode Selector + Quick Presets */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex rounded-xl border border-slate-800 bg-slate-900/90 p-1">
          {[
            { id: 'password' as const, label: 'Password', icon: KeyRound },
            { id: 'passphrase' as const, label: 'Passphrase', icon: Sparkles },
            { id: 'token' as const, label: 'API Token', icon: Terminal },
            { id: 'pin' as const, label: 'PIN', icon: Hash },
          ].map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              type="button"
              onClick={() => setMode(id)}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                mode === id
                  ? 'bg-emerald-500/20 text-emerald-300 shadow-sm ring-1 ring-emerald-500/40'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Icon className="h-3.5 w-3.5" />
              {label}
            </button>
          ))}
        </div>

        {!compact && (
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-[11px] uppercase tracking-wider text-slate-500 mr-1">Presets:</span>
            <button
              type="button"
              onClick={() => applyPreset('web')}
              className="rounded-lg border border-slate-800 bg-slate-900 px-2.5 py-1 text-xs text-slate-300 hover:border-slate-700 hover:bg-slate-800"
            >
              Web Standard
            </button>
            <button
              type="button"
              onClick={() => applyPreset('max')}
              className="rounded-lg border border-slate-800 bg-slate-900 px-2.5 py-1 text-xs text-slate-300 hover:border-slate-700 hover:bg-slate-800"
            >
              Max Security
            </button>
            <button
              type="button"
              onClick={() => applyPreset('memorable')}
              className="rounded-lg border border-slate-800 bg-slate-900 px-2.5 py-1 text-xs text-slate-300 hover:border-slate-700 hover:bg-slate-800"
            >
              Memorable
            </button>
            <button
              type="button"
              onClick={() => applyPreset('api')}
              className="rounded-lg border border-slate-800 bg-slate-900 px-2.5 py-1 text-xs text-slate-300 hover:border-slate-700 hover:bg-slate-800"
            >
              256-bit Key
            </button>
          </div>
        )}
      </div>

      {/* Generated Secret Display */}
      <div className="rounded-2xl border border-slate-800 bg-slate-950/90 p-5 shadow-inner">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
          <div className="min-h-[2.5rem] flex-1 flex items-center">
            {result ? (
              <ColorizedSecret value={result.value} className="text-lg sm:text-xl leading-relaxed" />
            ) : (
              <span className="text-sm text-slate-500">Generating...</span>
            )}
          </div>
          <div className="flex shrink-0 items-center gap-2">
            <button
              type="button"
              onClick={() => void generate()}
              title="Regenerate"
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 transition hover:border-slate-600 hover:bg-slate-800"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Regenerate
            </button>
            <button
              type="button"
              onClick={() => void handleCopy()}
              disabled={!result}
              className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
            >
              {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
              {copied ? 'Copied' : 'Copy'}
            </button>
            {onUseSecret && result && (
              <button
                type="button"
                onClick={() => onUseSecret(result.value)}
                className="inline-flex items-center gap-1.5 rounded-xl border border-emerald-500/40 bg-emerald-500/15 px-3.5 py-2 text-xs font-semibold text-emerald-300 transition hover:bg-emerald-500/25"
              >
                <Shield className="h-3.5 w-3.5" />
                {useSecretLabel}
              </button>
            )}
          </div>
        </div>

        <div className="mt-4 flex items-center gap-4 text-[11px] text-slate-500">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-slate-200" /> Letters
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-sky-400" /> Digits
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-amber-400" /> Symbols
          </span>
        </div>

        {error && (
          <div className="mt-3 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
            {error}
          </div>
        )}

        {result && (
          <div className="mt-4 border-t border-slate-800/80 pt-4">
            <StrengthMeter analysis={result.analysis} compact={compact} />
          </div>
        )}
      </div>

      {/* Mode-Specific Controls */}
      <div className="rounded-2xl border border-slate-800/90 bg-slate-900/50 p-5">
        <div className="mb-4 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
          <Sliders className="h-3.5 w-3.5 text-emerald-400" />
          Cryptographic Generator Options
        </div>

        {mode === 'password' && (
          <div className="space-y-5">
            <div>
              <div className="mb-2 flex items-center justify-between text-sm">
                <span className="text-slate-300">Password Length</span>
                <span className="rounded-md bg-slate-800 px-2.5 py-0.5 font-mono text-xs font-semibold text-emerald-300">
                  {pwOpts.length} chars
                </span>
              </div>
              <input
                type="range"
                min={8}
                max={64}
                value={pwOpts.length}
                onChange={(e) => setPwOpts({ ...pwOpts, length: Number(e.target.value) })}
                className="w-full accent-emerald-500 cursor-pointer"
              />
              <div className="mt-1 flex justify-between text-[11px] text-slate-500">
                <span>8</span>
                <span>16</span>
                <span>24</span>
                <span>32</span>
                <span>48</span>
                <span>64</span>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              {[
                { key: 'uppercase' as const, label: 'Uppercase (A-Z)' },
                { key: 'lowercase' as const, label: 'Lowercase (a-z)' },
                { key: 'digits' as const, label: 'Digits (0-9)' },
                { key: 'symbols' as const, label: 'Symbols (!@#)' },
              ].map(({ key, label }) => (
                <label
                  key={key}
                  className="flex cursor-pointer items-center gap-2.5 rounded-xl border border-slate-800 bg-slate-950/60 px-3 py-2.5 text-xs font-medium text-slate-200 hover:border-slate-700"
                >
                  <input
                    type="checkbox"
                    checked={pwOpts[key]}
                    onChange={(e) => setPwOpts({ ...pwOpts, [key]: e.target.checked })}
                    className="h-4 w-4 rounded accent-emerald-500"
                  />
                  {label}
                </label>
              ))}
            </div>

            {pwOpts.symbols && (
              <div>
                <label className="mb-1.5 block text-xs text-slate-400">Custom Symbol Pool</label>
                <input
                  type="text"
                  value={pwOpts.custom_symbols}
                  onChange={(e) => setPwOpts({ ...pwOpts, custom_symbols: e.target.value })}
                  className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-200 focus:border-emerald-500/60 focus:outline-none"
                />
              </div>
            )}

            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              {[
                {
                  key: 'exclude_ambiguous' as const,
                  label: 'Exclude ambiguous chars (0, O, o, 1, l, I, |)',
                },
                {
                  key: 'require_each_selected' as const,
                  label: 'Guarantee at least 1 char from each selected set',
                },
                {
                  key: 'avoid_sequential' as const,
                  label: 'Avoid sequential adjacency (abc, 123)',
                },
                {
                  key: 'avoid_repeating' as const,
                  label: 'Avoid adjacent repeating characters',
                },
              ].map(({ key, label }) => (
                <label
                  key={key}
                  className="flex cursor-pointer items-center gap-2.5 rounded-xl border border-slate-800/70 bg-slate-950/40 px-3 py-2 text-xs text-slate-300 hover:border-slate-700"
                >
                  <input
                    type="checkbox"
                    checked={pwOpts[key]}
                    onChange={(e) => setPwOpts({ ...pwOpts, [key]: e.target.checked })}
                    className="h-4 w-4 rounded accent-emerald-500"
                  />
                  {label}
                </label>
              ))}
            </div>
          </div>
        )}

        {mode === 'passphrase' && (
          <div className="space-y-4">
            <div>
              <div className="mb-2 flex items-center justify-between text-sm">
                <span className="text-slate-300">Word Count</span>
                <span className="rounded-md bg-slate-800 px-2.5 py-0.5 font-mono text-xs font-semibold text-emerald-300">
                  {ppOpts.word_count} words
                </span>
              </div>
              <input
                type="range"
                min={3}
                max={12}
                value={ppOpts.word_count}
                onChange={(e) => setPpOpts({ ...ppOpts, word_count: Number(e.target.value) })}
                className="w-full accent-emerald-500 cursor-pointer"
              />
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1.5 block text-xs text-slate-400">Separator</label>
                <select
                  value={ppOpts.separator}
                  onChange={(e) =>
                    setPpOpts({
                      ...ppOpts,
                      separator: e.target.value as PassphraseOptions['separator'],
                    })
                  }
                  className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-200 focus:border-emerald-500/60 focus:outline-none"
                >
                  <option value="-">Hyphen (-)</option>
                  <option value="_">Underscore (_)</option>
                  <option value=".">Period (.)</option>
                  <option value=" ">Space ( )</option>
                  <option value="/">Slash (/)</option>
                </select>
              </div>
              <div>
                <label className="mb-1.5 block text-xs text-slate-400">Capitalization</label>
                <select
                  value={ppOpts.capitalize}
                  onChange={(e) =>
                    setPpOpts({
                      ...ppOpts,
                      capitalize: e.target.value as PassphraseOptions['capitalize'],
                    })
                  }
                  className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-200 focus:border-emerald-500/60 focus:outline-none"
                >
                  <option value="title">Title Case</option>
                  <option value="lower">lowercase</option>
                  <option value="upper">UPPERCASE</option>
                  <option value="random">Random Per Word</option>
                </select>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <label className="flex cursor-pointer items-center gap-2.5 rounded-xl border border-slate-800 bg-slate-950/50 px-3 py-2 text-xs text-slate-300">
                <input
                  type="checkbox"
                  checked={ppOpts.include_number}
                  onChange={(e) => setPpOpts({ ...ppOpts, include_number: e.target.checked })}
                  className="h-4 w-4 rounded accent-emerald-500"
                />
                Append random digit
              </label>
              <label className="flex cursor-pointer items-center gap-2.5 rounded-xl border border-slate-800 bg-slate-950/50 px-3 py-2 text-xs text-slate-300">
                <input
                  type="checkbox"
                  checked={ppOpts.include_symbol}
                  onChange={(e) => setPpOpts({ ...ppOpts, include_symbol: e.target.checked })}
                  className="h-4 w-4 rounded accent-emerald-500"
                />
                Append random symbol
              </label>
            </div>
          </div>
        )}

        {mode === 'token' && (
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label className="mb-1.5 block text-xs text-slate-400">Token Encoding</label>
              <select
                value={tokenOpts.format}
                onChange={(e) =>
                  setTokenOpts({
                    ...tokenOpts,
                    format: e.target.value as TokenOptions['format'],
                  })
                }
                className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-200 focus:border-emerald-500/60 focus:outline-none"
              >
                <option value="base64url">URL-Safe Base64 Secret</option>
                <option value="hex">Hexadecimal Key</option>
                <option value="uuid">UUID v4</option>
              </select>
            </div>
            {tokenOpts.format !== 'uuid' && (
              <div>
                <div className="mb-1.5 flex items-center justify-between text-xs text-slate-400">
                  <span>Entropy Bytes</span>
                  <span className="font-mono text-emerald-300">{tokenOpts.byte_length * 8} bits</span>
                </div>
                <input
                  type="range"
                  min={16}
                  max={64}
                  step={8}
                  value={tokenOpts.byte_length}
                  onChange={(e) =>
                    setTokenOpts({ ...tokenOpts, byte_length: Number(e.target.value) })
                  }
                  className="w-full accent-emerald-500 cursor-pointer"
                />
              </div>
            )}
          </div>
        )}

        {mode === 'pin' && (
          <div className="space-y-4">
            <div>
              <div className="mb-2 flex items-center justify-between text-sm">
                <span className="text-slate-300">PIN Digits</span>
                <span className="rounded-md bg-slate-800 px-2.5 py-0.5 font-mono text-xs font-semibold text-emerald-300">
                  {pinOpts.length} digits
                </span>
              </div>
              <input
                type="range"
                min={4}
                max={16}
                value={pinOpts.length}
                onChange={(e) => setPinOpts({ ...pinOpts, length: Number(e.target.value) })}
                className="w-full accent-emerald-500 cursor-pointer"
              />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <label className="flex cursor-pointer items-center gap-2.5 rounded-xl border border-slate-800 bg-slate-950/50 px-3 py-2 text-xs text-slate-300">
                <input
                  type="checkbox"
                  checked={pinOpts.avoid_repeating}
                  onChange={(e) => setPinOpts({ ...pinOpts, avoid_repeating: e.target.checked })}
                  className="h-4 w-4 rounded accent-emerald-500"
                />
                No repeating digits
              </label>
              <label className="flex cursor-pointer items-center gap-2.5 rounded-xl border border-slate-800 bg-slate-950/50 px-3 py-2 text-xs text-slate-300">
                <input
                  type="checkbox"
                  checked={pinOpts.avoid_sequential}
                  onChange={(e) => setPinOpts({ ...pinOpts, avoid_sequential: e.target.checked })}
                  className="h-4 w-4 rounded accent-emerald-500"
                />
                No sequential digits (1234)
              </label>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
