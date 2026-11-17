'use client';

import {
  deriveRecoveryKeys,
  enrollPassword,
  enrollRecovery,
  unwrapAccountKeyWithRecovery,
  wipe,
} from '@crypwt/crypto';
import { MIN_PASSWORD_LENGTH } from '@crypwt/shared';
import Link from 'next/link';
import { useState, type FormEvent } from 'react';
import { Button, ErrorText, Field, Input, RevealOnce } from '@/components/ui';
import { api, errorMessage } from '@/lib/vault-context';

export default function RecoverPage() {
  const [email, setEmail] = useState('');
  const [recoveryKey, setRecoveryKey] = useState('');
  const [password, setPassword] = useState('');
  const [repeat, setRepeat] = useState('');
  const [replacement, setReplacement] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError('');
    if (password.length < MIN_PASSWORD_LENGTH)
      return setError(`Use at least ${MIN_PASSWORD_LENGTH} characters.`);
    if (password !== repeat) return setError('Passwords do not match.');
    setBusy(true);
    try {
      let keys;
      try {
        keys = deriveRecoveryKeys(recoveryKey);
      } catch {
        throw new Error('That is not a valid recovery key.');
      }
      const started = await api.auth.recoverStart(email, keys.recoveryAuthKey);
      const accountKey = unwrapAccountKeyWithRecovery(
        keys.recoveryKek,
        started.recoveryWrappedAccountKey,
      );
      const enrolled = await enrollPassword(accountKey, password);
      const { recoveryKey: next, ...recovery } = enrollRecovery(accountKey);
      await api.auth.recoverComplete({
        recoveryToken: started.recoveryToken,
        ...enrolled,
        ...recovery,
      });
      wipe(accountKey, keys.recoveryKek);
      setReplacement(next);
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  if (replacement) {
    return (
      <div className="space-y-4">
        <h1 className="text-xl font-semibold tracking-tight">Password reset</h1>
        <RevealOnce
          title="New recovery key"
          value={replacement}
          note="The old key no longer works. Save this one."
        />
        <Link href="/login" className="block text-[13px] text-muted hover:text-fg">
          Log in
        </Link>
      </div>
    );
  }

  return (
    <form onSubmit={submit} className="space-y-4">
      <h1 className="text-xl font-semibold tracking-tight">Reset password</h1>
      <Field label="Email">
        <Input
          type="email"
          autoComplete="username"
          required
          value={email}
          onChange={(e) => setEmail(e.target.value)}
        />
      </Field>
      <Field label="Recovery key">
        <Input
          autoComplete="off"
          spellCheck={false}
          required
          className="font-mono text-[12px]"
          value={recoveryKey}
          onChange={(e) => setRecoveryKey(e.target.value)}
        />
      </Field>
      <Field label="New master password" hint={`${MIN_PASSWORD_LENGTH}+ characters`}>
        <Input
          type="password"
          autoComplete="new-password"
          required
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
      </Field>
      <Field label="Repeat new password">
        <Input
          type="password"
          autoComplete="new-password"
          required
          value={repeat}
          onChange={(e) => setRepeat(e.target.value)}
        />
      </Field>
      <ErrorText>{error}</ErrorText>
      <Button variant="primary" type="submit" busy={busy} className="w-full">
        Reset password
      </Button>
      <Link href="/login" className="block text-[13px] text-muted hover:text-fg">
        Back to log in
      </Link>
    </form>
  );
}
