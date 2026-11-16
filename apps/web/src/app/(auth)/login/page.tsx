'use client';

import { ApiError } from '@crypwt/shared';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useEffect, useState, type FormEvent } from 'react';
import { Button, ErrorText, Field, Input } from '@/components/ui';
import { errorMessage, useVault } from '@/lib/vault-context';

export default function LoginPage() {
  const { state, login } = useVault();
  const router = useRouter();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [needsCode, setNeedsCode] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (state.status === 'unlocked') router.replace('/projects');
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
