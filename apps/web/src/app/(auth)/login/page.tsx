'use client';

import { ApiError } from '@crypwt/shared';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useEffect, useState, type FormEvent } from 'react';
import { Button, ErrorText, Field, Input } from '@/components/ui';
import { KeyIcon } from '@/components/icons';
import { passkeySupport, usePasskeyShortcut } from '@/lib/passkey';
import { errorMessage, useVault } from '@/lib/vault-context';
import { takeReturnTo } from '@/lib/return-to';

export default function LoginPage() {
  const { state, login, loginWithPasskey } = useVault();
  const router = useRouter();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [needsCode, setNeedsCode] = useState(false);
  const [busy, setBusy] = useState(false);
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  const [canPasskey, setCanPasskey] = useState(false);

  useEffect(() => {
    void passkeySupport().then((support) => setCanPasskey(support !== 'unsupported'));
  }, []);

  const shortcut = usePasskeyShortcut(
    canPasskey && !busy && !passkeyBusy,
    () => void withPasskey(),
  );

  async function withPasskey() {
    setPasskeyBusy(true);
    setError('');
    try {
      await loginWithPasskey();
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setPasskeyBusy(false);
    }
  }
  const [error, setError] = useState('');

  useEffect(() => {
    if (state.status === 'unlocked') router.replace(takeReturnTo());
    if (state.status === 'locked') router.replace('/unlock');
  }, [state.status, router]);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      await login(email, password, code);
    } catch (caught) {
      if (caught instanceof ApiError && caught.code === 'totp_required') setNeedsCode(true);
      else setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="space-y-4">
      <h1 className="text-xl font-semibold tracking-tight">Log in</h1>
      <Field label="Email">
        <Input
          type="email"
          autoComplete="username"
          required
          autoFocus
          value={email}
          onChange={(e) => setEmail(e.target.value)}
        />
      </Field>
      <Field label="Master password">
        <Input
          type="password"
          autoComplete="current-password"
          required
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
      </Field>
      {needsCode && (
        <Field label="Two-factor code">
          <Input
            inputMode="numeric"
            autoComplete="one-time-code"
            required
            autoFocus
            value={code}
            onChange={(e) => setCode(e.target.value)}
          />
        </Field>
      )}
      <ErrorText>{error}</ErrorText>
      <Button variant="primary" type="submit" busy={busy} className="w-full">
        Log in
      </Button>
      {canPasskey && (
        <>
          <div className="flex items-center gap-3 text-[12px] text-faint">
            <span className="h-px flex-1 bg-line" />
            or
            <span className="h-px flex-1 bg-line" />
          </div>
          <Button
            type="button"
            className="w-full"
            busy={passkeyBusy}
            disabled={busy}
            onClick={() => void withPasskey()}
            aria-keyshortcuts={
              shortcut ? (shortcut.startsWith('⌘') ? 'Meta+K' : 'Control+K') : undefined
            }
          >
            <KeyIcon width={14} height={14} />
            Log in with a passkey
            {shortcut && (
              <kbd className="ml-1.5 rounded border border-line-strong px-1.5 font-sans text-[11px] font-medium text-faint">
                {shortcut}
              </kbd>
            )}
          </Button>
        </>
      )}
      <div className="flex justify-between text-[13px] text-muted">
        <Link href="/register" className="hover:text-fg">
          Create account
        </Link>
        <Link href="/recover" className="hover:text-fg">
          Forgot password
        </Link>
      </div>
    </form>
  );
}
