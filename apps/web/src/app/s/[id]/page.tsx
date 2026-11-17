'use client';

import {
  ApiError,
  isSensitive,
  openShare,
  secretType,
  type SharedSecret,
  type ShareLinkStatus,
} from '@crypwt/shared';
import { useParams } from 'next/navigation';
import { useEffect, useRef, useState } from 'react';
import { AlertIcon, ShieldIcon } from '@/components/icons';
import { EnvCopyBar } from '@/components/secrets-tab';
import { Button, Callout, ErrorText, Muted, Panel, SecretValue } from '@/components/ui';
import { api, errorMessage } from '@/lib/vault-context';

type State =
  | { step: 'checking' }
  | { step: 'ready'; status: ShareLinkStatus }
  | { step: 'opened'; secret: SharedSecret }
  /** Used, revoked, expired or never existed: the server does not say which. */
  | { step: 'gone' }
  /** The link arrived without its key (the part after #), e.g. cut off when pasted. */
  | { step: 'incomplete' };

function Shown({ secret }: { secret: SharedSecret }) {
  const definition = secretType(secret.type);
  const labelFor = (key: string) => definition.fields.find((f) => f.key === key)?.label ?? key;
  return (
    <div className="space-y-4">
      <Callout tone="warn" icon={<AlertIcon />}>
        This link is now used up. Copy what you need before you leave this page.
      </Callout>
      <Panel className="space-y-4 p-4">
        <div>
          <p className="font-semibold">{secret.label}</p>
          <p className="text-[12px] text-muted">{definition.name}</p>
        </div>
        {secret.type === 'env' && <EnvCopyBar fields={secret.payload.fields} />}
        <dl className="space-y-3">
          {Object.entries(secret.payload.fields).map(([key, value]) => (
            <div key={key} className="grid items-start gap-1 sm:grid-cols-[120px_1fr]">
              <dt className="text-[12px] font-medium text-muted">{labelFor(key)}</dt>
              <dd className="min-w-0">
                <SecretValue value={value} sensitive={isSensitive(secret.type, key)} />
              </dd>
            </div>
          ))}
        </dl>
        {secret.payload.notes && (
          <p className="whitespace-pre-wrap text-[13px] text-muted">{secret.payload.notes}</p>
        )}
      </Panel>
    </div>
  );
}

export default function SharedSecretPage() {
  const { id } = useParams<{ id: string }>();
  const [state, setState] = useState<State>({ step: 'checking' });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  // The key lives only in memory once read; it is also cleared from the address bar.
  const key = useRef('');

  useEffect(() => {
    // Effects can run twice in development; the first run already took the key from the URL.
    if (!key.current) key.current = window.location.hash.slice(1);
    if (window.location.hash) {
      window.history.replaceState(null, '', window.location.pathname);
    }
    if (!key.current) {
      setState({ step: 'incomplete' });
      return;
    }
    api.shares.status(id).then(
      (status) => setState({ step: 'ready', status }),
      (caught) =>
        caught instanceof ApiError && (caught.status === 410 || caught.status === 404)
          ? setState({ step: 'gone' })
          : setError(errorMessage(caught)),
    );
  }, [id]);

  // Opening is a deliberate click, so link previews in chat apps cannot use the link up.
  async function reveal() {
    setBusy(true);
    setError('');
    try {
      const secret = await openShare(api, id, key.current);
      key.current = '';
      setState({ step: 'opened', secret });
    } catch (caught) {
      if (caught instanceof ApiError && caught.status === 410) setState({ step: 'gone' });
      else setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="mx-auto flex min-h-dvh w-full max-w-lg flex-col justify-center px-4 py-16">
      <p className="mb-8 text-[15px] font-bold tracking-tight">crypwt</p>
      <div className="space-y-4">
        {state.step === 'checking' && !error && <Muted>Checking the link</Muted>}

        {state.step === 'ready' && (
          <>
            <h1 className="text-xl font-semibold tracking-tight">A secret was shared with you</h1>
            <Muted>
              {state.status.sharedBy ? `${state.status.sharedBy} sent you` : 'You were sent'} a
              one-time link. It can be revealed once; after that it stops working. It expires{' '}
              {new Date(state.status.expiresAt).toLocaleString()}.
            </Muted>
            <Button variant="primary" className="w-full" busy={busy} onClick={() => void reveal()}>
              <ShieldIcon width={14} height={14} />
              Reveal secret
            </Button>
            <p className="text-[12px] text-faint">
              It was encrypted in the sender&apos;s browser and is decrypted here. The key is part
              of the link and never reaches the server.
            </p>
          </>
        )}

        {state.step === 'opened' && <Shown secret={state.secret} />}

        {state.step === 'gone' && (
          <>
            <h1 className="text-xl font-semibold tracking-tight">This link no longer works</h1>
            <Muted>
              It was already opened, revoked, or it expired. If you did not open it yourself, tell
              the person who sent it: someone else may have, and they should change the secret.
            </Muted>
          </>
        )}

        {state.step === 'incomplete' && (
          <>
            <h1 className="text-xl font-semibold tracking-tight">This link is incomplete</h1>
            <Muted>
              The part after the # is missing; it holds the key. Copy the whole link again. Nothing
              was opened.
            </Muted>
          </>
        )}

        <ErrorText>{error}</ErrorText>
      </div>
    </main>
  );
}
