'use client';

import { fromBase64Url, seal, wipe } from '@crypwt/crypto';
import { CLI_LOGIN_CONTEXT, type CliLoginInfo } from '@crypwt/shared';
import { useRouter } from 'next/navigation';
import { useEffect, useState } from 'react';
import { Button, Callout, ErrorText, Input, Muted } from '@/components/ui';
import { setReturnTo } from '@/lib/return-to';
import { api, errorMessage, useVault } from '@/lib/vault-context';

type Stage = 'enter' | 'review' | 'approved' | 'denied';

const normalize = (code: string) => {
  const bare = code.toUpperCase().replace(/[^A-Z0-9]/g, '');
  return bare.length === 8 ? `${bare.slice(0, 4)}-${bare.slice(4)}` : bare;
};

/**
 * Approves `crypwt login`. The terminal shows a code and opens this page; once the person
 * confirms the codes match, the unlocked vault seals the account key to the CLI's one-time
 * public key. The server only ever relays that ciphertext.
 */
export default function CliLoginPage() {
  const { state } = useVault();
  const router = useRouter();
  const [code, setCode] = useState('');
  const [request, setRequest] = useState<CliLoginInfo | null>(null);
  const [stage, setStage] = useState<Stage>('enter');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  // The code arrives in the link; read it on the client so the page stays static.
  useEffect(() => {
    const fromLink = new URLSearchParams(window.location.search).get('code');
    if (fromLink) setCode(normalize(fromLink));
  }, []);

  // Log in or unlock first, then come back here.
  useEffect(() => {
    if (state.status !== 'anonymous' && state.status !== 'locked') return;
    setReturnTo(`/cli-login${window.location.search}`);
    router.replace(state.status === 'anonymous' ? '/login' : '/unlock');
  }, [state.status, router]);

  const unlocked = state.status === 'unlocked';
  useEffect(() => {
    if (!unlocked || stage !== 'enter' || normalize(code).length !== 9) return;
    let cancelled = false;
    setError('');
    api.account.cliLogin(normalize(code)).then(
      (found) => {
        if (cancelled) return;
        setRequest(found);
        setStage('review');
      },
      (caught) => !cancelled && setError(errorMessage(caught)),
    );
    return () => {
      cancelled = true;
    };
  }, [unlocked, code, stage]);

  if (state.status !== 'unlocked') return null;
  const { vault, account } = state;

  async function approve() {
    if (!request) return;
    setBusy(true);
    setError('');
    const accountKey = vault.exportAccountKey();
    try {
      const sealedAccountKey = seal(
        fromBase64Url(request.publicKey),
        accountKey,
        CLI_LOGIN_CONTEXT.accountKey,
      );
      await api.account.approveCliLogin(request.code, { sealedAccountKey });
      setStage('approved');
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      wipe(accountKey);
      setBusy(false);
    }
  }

  async function deny() {
    if (!request) return;
    setBusy(true);
    try {
      await api.account.denyCliLogin(request.code);
      setStage('denied');
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  if (stage === 'approved') {
    return (
      <div className="space-y-3">
        <h1 className="text-xl font-semibold tracking-tight">CLI signed in</h1>
        <Muted>Go back to your terminal. You can close this tab.</Muted>
      </div>
    );
  }
  if (stage === 'denied') {
    return (
      <div className="space-y-3">
        <h1 className="text-xl font-semibold tracking-tight">Login declined</h1>
        <Muted>The terminal was told no. Nothing was shared.</Muted>
      </div>
    );
  }

  if (stage === 'enter' || !request) {
    return (
      <div className="space-y-4">
        <h1 className="text-xl font-semibold tracking-tight">Sign in the CLI</h1>
        <Muted>
          Enter the code <code>crypwt login</code> shows in your terminal.
        </Muted>
        <Input
          autoFocus
          placeholder="XXXX-XXXX"
          value={code}
          onChange={(event) => setCode(normalize(event.target.value))}
          className="font-mono tracking-widest uppercase"
        />
        <ErrorText>{error}</ErrorText>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <h1 className="text-xl font-semibold tracking-tight">Sign in the CLI?</h1>
      <Muted>
        A terminal wants to use <strong>{account.email}</strong>.
      </Muted>
      <div className="rounded-md border border-line px-4 py-3 text-center font-mono text-2xl tracking-[0.3em]">
        {request.code}
      </div>
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-[13px]">
        <dt className="text-muted">Device</dt>
        <dd>{request.deviceName}</dd>
        <dt className="text-muted">From</dt>
        <dd>{request.ip}</dd>
        <dt className="text-muted">Started</dt>
        <dd>{new Date(request.createdAt).toLocaleTimeString()}</dd>
      </dl>
      <Callout tone="warn">
        Approve only if you just ran <code>crypwt login</code> yourself and the terminal shows this
        same code. Approving gives that terminal your vault key.
      </Callout>
      <ErrorText>{error}</ErrorText>
      <div className="flex gap-2">
        <Button variant="primary" className="flex-1" disabled={busy} onClick={() => void approve()}>
          Approve
        </Button>
        <Button className="flex-1" disabled={busy} onClick={() => void deny()}>
          Decline
        </Button>
      </div>
    </div>
  );
}
