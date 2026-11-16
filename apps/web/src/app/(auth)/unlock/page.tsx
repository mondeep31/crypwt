'use client';

import { useRouter } from 'next/navigation';
import { useEffect, useState, type FormEvent } from 'react';
import { Button, ErrorText, Field, Input, Muted } from '@/components/ui';
import { errorMessage, useVault } from '@/lib/vault-context';

export default function UnlockPage() {
  const { state, unlock, logout } = useVault();
  const router = useRouter();
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (state.status === 'unlocked') router.replace('/projects');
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
