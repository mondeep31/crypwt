'use client';

import { useRouter } from 'next/navigation';
import { useEffect, useState, type FormEvent } from 'react';
import { Button, ErrorText, Field, Input, Muted } from '@/components/ui';
import { KeyIcon } from '@/components/icons';
import { passkeySupport, usePasskeyShortcut } from '@/lib/passkey';
import { api, errorMessage, useVault } from '@/lib/vault-context';
import { takeReturnTo } from '@/lib/return-to';

export default function UnlockPage() {
  const { state, unlock, unlockWithPasskey, logout } = useVault();
  const router = useRouter();
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  /** Offered only when this account has a passkey and the browser can use one. */
  const [canPasskey, setCanPasskey] = useState(false);
  const [error, setError] = useState('');

  const locked = state.status === 'locked';
  useEffect(() => {
    if (!locked) return;
    let cancelled = false;
    void Promise.all([passkeySupport(), api.account.passkeys()])
      .then(([support, { passkeys }]) => {
        if (!cancelled) setCanPasskey(support !== 'unsupported' && passkeys.length > 0);
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [locked]);

  const shortcut = usePasskeyShortcut(
    canPasskey && !busy && !passkeyBusy,
    () => void withPasskey(),
  );

  async function withPasskey() {
    setPasskeyBusy(true);
    setError('');
    try {
      await unlockWithPasskey();
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setPasskeyBusy(false);
    }
  }

  useEffect(() => {
    if (state.status === 'unlocked') router.replace(takeReturnTo());
    if (state.status === 'anonymous') router.replace('/login');
  }, [state.status, router]);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      await unlock(password);
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  if (state.status !== 'locked') return null;
  return (
    <form onSubmit={submit} className="space-y-4">
      <h1 className="text-xl font-semibold tracking-tight">Unlock</h1>
      <Muted>{state.account.email}</Muted>
      <Field label="Master password">
        <Input
          type="password"
          autoComplete="current-password"
          required
          autoFocus
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
      </Field>
      <ErrorText>{error}</ErrorText>
      <Button variant="primary" type="submit" busy={busy} className="w-full">
        Unlock
      </Button>
      {canPasskey && (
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
          Unlock with a passkey
          {shortcut && (
            <kbd className="ml-1.5 rounded border border-line-strong px-1.5 font-sans text-[11px] font-medium text-faint">
              {shortcut}
            </kbd>
          )}
        </Button>
      )}
      <button
        type="button"
        onClick={() => void logout()}
        className="block text-[13px] text-muted hover:text-fg"
      >
        Log out
      </button>
    </form>
  );
}
