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

const cx = (...parts: (string | false | undefined)[]) => parts.filter(Boolean).join(' ');

type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'danger';

const BUTTON: Record<ButtonVariant, string> = {
  primary: 'bg-fg text-bg hover:bg-white',
  secondary: 'border border-line bg-surface text-fg hover:bg-raised',
  ghost: 'text-muted hover:text-fg',
  danger: 'border border-line text-danger hover:bg-raised',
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
        'inline-flex shrink-0 items-center justify-center whitespace-nowrap rounded-md text-[13px] font-semibold transition-colors',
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
  'w-full rounded-md border border-line bg-surface px-3 text-fg placeholder:text-faint focus:border-muted focus:outline-none';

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

export function Select({ className, children, ...props }: SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select {...props} className={cx(FIELD, 'h-9 appearance-none', className)}>
      {children}
    </select>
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

export function Badge({ children, tone }: { children: ReactNode; tone?: 'warn' }) {
  return (
    <span
      className={cx(
        'rounded border border-line px-1.5 py-0.5 text-[11px] font-medium',
        tone === 'warn' ? 'text-fg' : 'text-muted',
      )}
    >
      {children}
    </span>
  );
}

export function Panel({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <div className={cx('rounded-lg border border-line bg-surface', className)}>{children}</div>
  );
}

export function Section({
  title,
  action,
  children,
}: {
  title: string;
  action?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section className="space-y-3">
      <div className="flex h-9 items-center justify-between">
        <h2 className="text-[13px] font-semibold text-muted">{title}</h2>
        {action}
      </div>
      {children}
    </section>
  );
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
      <code className="block break-all rounded-md border border-line bg-bg p-3 font-mono text-[12px]">
        {value}
      </code>
      <Muted>{note}</Muted>
    </Panel>
  );
}
