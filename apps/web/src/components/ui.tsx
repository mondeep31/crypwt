'use client';

import {
  useEffect,
  useState,
  type ButtonHTMLAttributes,
  type InputHTMLAttributes,
  type ReactNode,
  type SelectHTMLAttributes,
  type TextareaHTMLAttributes,
} from 'react';
import { ChevronDownIcon } from './icons';

export const cx = (...parts: (string | false | null | undefined)[]) =>
  parts.filter(Boolean).join(' ');

type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'danger';

const BUTTON: Record<ButtonVariant, string> = {
  primary: 'bg-fg text-bg shadow-sm hover:bg-white',
  secondary: 'border border-line-strong bg-raised text-fg hover:bg-hover',
  ghost: 'text-muted hover:text-fg',
  danger: 'border border-danger/40 bg-danger-soft text-danger hover:border-danger/70',
};

export function Button({
  variant = 'secondary',
  busy,
  className,
  children,
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: ButtonVariant; busy?: boolean }) {
  return (
    <button
      {...props}
      disabled={props.disabled || busy}
      className={cx(
        'inline-flex shrink-0 items-center justify-center gap-1.5 whitespace-nowrap rounded-md text-[13px] font-semibold transition-colors',
        'disabled:cursor-not-allowed disabled:opacity-50',
        variant !== 'ghost' && 'h-9 px-3.5',
        BUTTON[variant],
        className,
      )}
    >
      {busy ? 'Working' : children}
    </button>
  );
}

const FIELD =
  'w-full rounded-md border border-line-strong bg-bg px-3 text-fg transition-colors placeholder:text-faint hover:border-faint focus:border-accent focus:outline-none disabled:opacity-60';

export function Input({ className, ...props }: InputHTMLAttributes<HTMLInputElement>) {
  return <input {...props} className={cx(FIELD, 'h-9', className)} />;
}

export function Textarea({ className, ...props }: TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return (
    <textarea
      {...props}
      spellCheck={false}
      className={cx(FIELD, 'min-h-28 py-2 font-mono text-[12px] leading-relaxed', className)}
    />
  );
}

export function Select({
  className,
  children,
  style,
  ...props
}: SelectHTMLAttributes<HTMLSelectElement>) {
  // Defaults live here, not on the <select>, so a caller's h-* / w-* actually wins.
  const sized = cx(
    'relative block',
    className?.match(/\bh-/) ? false : 'h-9',
    className?.match(/\bw-/) ? false : 'w-full',
    className,
  );
  return (
    <span className={sized}>
      <select
        {...props}
        style={{ ...style, paddingRight: '2rem' }}
        className="h-full w-full cursor-pointer appearance-none rounded-md border border-line-strong bg-bg pl-3 font-medium text-fg transition-colors hover:border-faint focus:border-accent focus:outline-none disabled:cursor-not-allowed disabled:opacity-60"
      >
        {children}
      </select>
      <ChevronDownIcon
        width={14}
        height={14}
        className="pointer-events-none absolute top-1/2 right-2.5 -translate-y-1/2 text-muted"
      />
    </span>
  );
}

export function Field({
  label,
  hint,
  children,
}: {
  label: string;
  hint?: string;
  children: ReactNode;
}) {
  return (
    <label className="block">
      <span className="mb-1.5 flex items-baseline justify-between text-[12px] font-medium text-muted">
        {label}
        {hint && <span className="font-normal text-faint">{hint}</span>}
      </span>
      {children}
    </label>
  );
}

export function ErrorText({ children }: { children?: ReactNode }) {
  if (!children) return null;
  return (
    <p role="alert" className="text-[13px] text-danger">
      {children}
    </p>
  );
}

export function Muted({ children, className }: { children: ReactNode; className?: string }) {
  return <p className={cx('text-[13px] text-muted', className)}>{children}</p>;
}

type Tone = 'neutral' | 'warn' | 'accent' | 'danger' | 'ok';

const BADGE: Record<Tone, string> = {
  neutral: 'border-line-strong text-muted',
  warn: 'border-warn/30 bg-warn-soft text-warn',
  accent: 'border-accent/30 bg-accent-soft text-accent',
  danger: 'border-danger/30 bg-danger-soft text-danger',
  ok: 'border-ok/30 text-ok',
};

export function Badge({
  children,
  tone = 'neutral',
  title,
}: {
  children: ReactNode;
  tone?: Tone;
  title?: string;
}) {
  return (
    <span
      title={title}
      className={cx(
        'inline-flex shrink-0 items-center gap-1 rounded border px-1.5 py-px text-[11px] font-medium leading-4',
        BADGE[tone],
      )}
    >
      {children}
    </span>
  );
}

/** A soft notice band: information, a warning, or a problem. */
export function Callout({
  tone = 'neutral',
  icon,
  children,
  className,
}: {
  tone?: Tone;
  icon?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <div
      className={cx(
        'flex items-start gap-3 rounded-lg border px-4 py-3 text-[13px]',
        tone === 'neutral' && 'border-line bg-surface text-muted',
        tone !== 'neutral' && BADGE[tone],
        className,
      )}
    >
      {icon && <span className="mt-0.5 shrink-0">{icon}</span>}
      <div className="min-w-0 flex-1">{children}</div>
    </div>
  );
}

export function Panel({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <div className={cx('rounded-lg border border-line bg-surface', className)}>{children}</div>
  );
}

export function Section({
  title,
  description,
  action,
  children,
}: {
  title: string;
  description?: ReactNode;
  action?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section className="space-y-3">
      <div className="flex min-h-9 items-center justify-between gap-4">
        <div>
          <h2 className="text-[13px] font-semibold text-fg">{title}</h2>
          {description && <p className="text-[12px] text-muted">{description}</p>}
        </div>
        {action}
      </div>
      {children}
    </section>
  );
}

/** Title row at the top of a page, with an optional breadcrumb and actions. */
export function PageHeader({
  crumbs,
  title,
  badges,
  description,
  actions,
}: {
  crumbs?: ReactNode;
  title: ReactNode;
  badges?: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <header className="space-y-1">
      {crumbs && (
        <nav aria-label="Breadcrumb" className="flex items-center gap-1.5 text-[12px] text-muted">
          {crumbs}
        </nav>
      )}
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-3">
        <div className="flex min-w-0 items-center gap-3">
          <h1 className="truncate text-xl font-semibold tracking-tight">{title}</h1>
          {badges}
        </div>
        {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
      </div>
      {description && <p className="max-w-2xl text-[13px] text-muted">{description}</p>}
    </header>
  );
}

export function EmptyState({
  icon,
  title,
  children,
  action,
}: {
  icon?: ReactNode;
  title: string;
  children?: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-center rounded-lg border border-dashed border-line-strong px-6 py-12 text-center">
      {icon && (
        <span className="mb-3 flex size-10 items-center justify-center rounded-full border border-line-strong bg-raised text-muted">
          {icon}
        </span>
      )}
      <p className="font-semibold">{title}</p>
      {children && <div className="mt-1 max-w-sm text-[13px] text-muted">{children}</div>}
      {action && <div className="mt-5">{action}</div>}
    </div>
  );
}

export function Tabs<T extends string>({
  tabs,
  value,
  onChange,
}: {
  tabs: { id: T; label: string; count?: number }[];
  value: T;
  onChange: (tab: T) => void;
}) {
  return (
    // Horizontal scroll only. overflow-x: auto also forces overflow-y to auto,
    // and the active underline hangs 1px past the row, which painted a scrollbar.
    <div className="-mx-1 overflow-x-auto overflow-y-hidden px-1">
      <div role="tablist" className="flex gap-1 border-b border-line text-[13px] font-semibold">
        {tabs.map((tab) => (
          <button
            key={tab.id}
            role="tab"
            aria-selected={value === tab.id}
            onClick={() => onChange(tab.id)}
            className={cx(
              '-mb-px flex items-center gap-2 whitespace-nowrap border-b-2 px-2 pb-2.5 pt-1 transition-colors',
              value === tab.id
                ? 'border-accent text-fg'
                : 'border-transparent text-muted hover:text-fg',
            )}
          >
            {tab.label}
            {tab.count !== undefined && (
              <span className="rounded bg-raised px-1.5 text-[11px] font-medium text-muted">
                {tab.count}
              </span>
            )}
          </button>
        ))}
      </div>
    </div>
  );
}

/** A coloured initial, used for orgs and people. */
export function Avatar({ name, size = 'md' }: { name: string; size?: 'sm' | 'md' }) {
  const hue = [...name].reduce((h, c) => (h * 31 + c.charCodeAt(0)) % 360, 7);
  return (
    <span
      aria-hidden="true"
      style={{ backgroundColor: `hsl(${hue} 40% 22%)`, color: `hsl(${hue} 70% 80%)` }}
      className={cx(
        'inline-flex shrink-0 items-center justify-center rounded-md font-bold uppercase',
        size === 'sm' ? 'size-5 text-[10px]' : 'size-7 text-[12px]',
      )}
    >
      {name.trim().charAt(0) || '?'}
    </span>
  );
}

export function timeAgo(iso: string): string {
  const seconds = Math.round((Date.now() - new Date(iso).getTime()) / 1000);
  if (seconds < 60) return 'just now';
  const units: [number, string][] = [
    [60, 'minute'],
    [3600, 'hour'],
    [86400, 'day'],
    [2592000, 'month'],
    [31536000, 'year'],
  ];
  let unit = units[0]!;
  for (const candidate of units) if (seconds >= candidate[0]) unit = candidate;
  const n = Math.floor(seconds / unit[0]);
  return `${n} ${unit[1]}${n === 1 ? '' : 's'} ago`;
}

/** A value that is masked until asked for, with a copy button. */
export function SecretValue({ value, sensitive }: { value: string; sensitive: boolean }) {
  const [shown, setShown] = useState(!sensitive);
  const multiline = value.includes('\n');
  return (
    <div className="flex items-start gap-3">
      <code
        className={cx(
          'min-w-0 flex-1 break-all font-mono text-[12px] text-fg',
          multiline &&
            shown &&
            'max-h-64 overflow-auto whitespace-pre rounded-md border border-line bg-bg p-2',
        )}
      >
        {shown ? value : '••••••••••••'}
      </code>
      {sensitive && (
        <Button variant="ghost" type="button" onClick={() => setShown((v) => !v)}>
          {shown ? 'Hide' : 'Show'}
        </Button>
      )}
      <CopyButton value={value} />
    </div>
  );
}

export function CopyButton({ value, label = 'Copy' }: { value: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!copied) return;
    const timer = setTimeout(() => setCopied(false), 1500);
    return () => clearTimeout(timer);
  }, [copied]);
  return (
    <Button
      variant="ghost"
      type="button"
      onClick={() => {
        void navigator.clipboard.writeText(value).then(() => setCopied(true));
      }}
    >
      {copied ? 'Copied' : label}
    </Button>
  );
}

/** Shown once after creation: recovery keys, API tokens, invite links. */
export function RevealOnce({ title, value, note }: { title: string; value: string; note: string }) {
  return (
    <Panel className="space-y-2 p-4">
      <div className="flex items-center justify-between">
        <p className="text-[13px] font-semibold">{title}</p>
        <CopyButton value={value} />
      </div>
      {/* pre-wrap keeps multi-line values (recovery codes) one per line. */}
      <code className="block whitespace-pre-wrap break-all rounded-md border border-line bg-bg p-3 font-mono text-[12px]">
        {value}
      </code>
      <Muted>{note}</Muted>
    </Panel>
  );
}
