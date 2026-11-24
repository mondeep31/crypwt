'use client';

import { MIN_PASSWORD_LENGTH, type SignupMode } from '@crypwt/shared';
import Link from 'next/link';
import { useRouter, useSearchParams } from 'next/navigation';
import { Suspense, useEffect, useState, type FormEvent } from 'react';
import { Button, ErrorText, Field, Input, Muted, RevealOnce } from '@/components/ui';
import { api, errorMessage, useVault } from '@/lib/vault-context';
import { takeReturnTo } from '@/lib/return-to';

function RegisterForm() {
  const { state, register } = useVault();
  const router = useRouter();
  const params = useSearchParams();
  const invite = params.get('invite') ?? undefined;
  const invitedEmail = params.get('email');
  const [email, setEmail] = useState(invitedEmail ?? '');
  // An invite only works for the address it was sent to, so that address is fixed.
  const emailLocked = Boolean(invite && invitedEmail);
  const [password, setPassword] = useState('');
  const [repeat, setRepeat] = useState('');
  const [mode, setMode] = useState<SignupMode>();
  const [recoveryKey, setRecoveryKey] = useState('');
  const [started, setStarted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    api.auth.signupMode().then(
      (r) => setMode(r.mode),
      () => undefined,
    );
  }, []);

  // Someone already signed in has no business here, but a fresh account must see its recovery key first.
  useEffect(() => {
    if (started) return;
    if (state.status === 'unlocked') router.replace(takeReturnTo());
    if (state.status === 'locked') router.replace('/unlock');
  }, [state.status, started, router]);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError('');
    if (password.length < MIN_PASSWORD_LENGTH)
      return setError(`Use at least ${MIN_PASSWORD_LENGTH} characters.`);
    if (password !== repeat) return setError('Passwords do not match.');
    setBusy(true);
    setStarted(true);
    try {
      setRecoveryKey(await register(email, password, invite));
    } catch (caught) {
      setStarted(false);
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  if (recoveryKey) {
    return (
      <div className="space-y-4">
        <h1 className="text-xl font-semibold tracking-tight">Save your recovery key</h1>
        <RevealOnce
          title="Recovery key"
          value={recoveryKey}
          note="Shown once. It is the only way back in if you forget the master password."
        />
        <Button variant="primary" className="w-full" onClick={() => router.replace(takeReturnTo())}>
          I saved it
        </Button>
      </div>
    );
  }

  const closed = mode === 'invite_only' && !invite;
  return (
    <form onSubmit={submit} className="space-y-4">
      <h1 className="text-xl font-semibold tracking-tight">Create account</h1>
      {mode === 'first_user' && <Muted>The first account administers this instance.</Muted>}
      {closed && <Muted>Registration is by invite. Open the link you were sent.</Muted>}
      <Field label="Email" hint={emailLocked ? 'from your invite' : undefined}>
        <Input
          type="email"
          autoComplete="username"
          required
          readOnly={emailLocked}
          value={email}
          onChange={(e) => setEmail(e.target.value)}
        />
      </Field>
      <Field label="Master password" hint={`${MIN_PASSWORD_LENGTH}+ characters`}>
        <Input
          type="password"
          autoComplete="new-password"
          required
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
      </Field>
      <Field label="Repeat password">
        <Input
          type="password"
          autoComplete="new-password"
          required
          value={repeat}
          onChange={(e) => setRepeat(e.target.value)}
        />
      </Field>
      <ErrorText>{error}</ErrorText>
      <Button variant="primary" type="submit" busy={busy} disabled={closed} className="w-full">
        Create account
      </Button>
      <Link href="/login" className="block text-[13px] text-muted hover:text-fg">
        Log in instead
      </Link>
    </form>
  );
}

export default function RegisterPage() {
  return (
    <Suspense>
      <RegisterForm />
    </Suspense>
  );
}
