'use client';

import { SHARE_EXPIRY_HOURS, type Project, type SecretMeta } from '@crypwt/shared';
import { useState, type FormEvent } from 'react';
import { errorMessage, useUnlocked } from '@/lib/vault-context';
import { Modal } from './dialog';
import { Button, CopyButton, ErrorText, Field, Muted, Select } from './ui';

type Hours = (typeof SHARE_EXPIRY_HOURS)[number];
const EXPIRY_LABEL: Record<Hours, string> = { 1: '1 hour', 24: '1 day', 168: '7 days' };

/** Creates a one-time link to the current version of a secret. */
export function ShareLinkDialog({
  project,
  secret,
  open,
  onClose,
}: {
  project: Project;
  secret: SecretMeta;
  open: boolean;
  onClose: () => void;
}) {
  const { vault } = useUnlocked();
  const [hours, setHours] = useState<Hours>(24);
  const [created, setCreated] = useState<{ link: string; expiresAt: string }>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  // The link is shown once; closing forgets it, so reopening starts a new one.
  const close = () => {
    setCreated(undefined);
    setError('');
    onClose();
  };

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      setCreated(await vault.shareSecret(project, secret.id, hours));
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      open={open}
      onClose={close}
      title={`Share "${secret.label}"`}
      description="A link that reveals this secret once, to anyone who has it. They do not need an account."
    >
      {created ? (
        <div className="space-y-3">
          <div className="flex items-start gap-2 rounded-md border border-line bg-bg p-3">
            <code className="min-w-0 flex-1 break-all font-mono text-[12px]">{created.link}</code>
            <CopyButton value={created.link} label="Copy link" />
          </div>
          <Muted>
            Works once, until {new Date(created.expiresAt).toLocaleString()}. Send it privately:
            whoever opens it first sees the secret. You can revoke it in Account settings.
          </Muted>
          <div className="flex justify-end">
            <Button variant="primary" onClick={close}>
              Done
            </Button>
          </div>
        </div>
      ) : (
        <form onSubmit={submit} className="space-y-4">
          <Field label="Expires after">
            <Select value={hours} onChange={(e) => setHours(Number(e.target.value) as Hours)}>
              {SHARE_EXPIRY_HOURS.map((h) => (
                <option key={h} value={h}>
                  {EXPIRY_LABEL[h]}
                </option>
              ))}
            </Select>
          </Field>
          <Muted>
            The link holds a copy of version {secret.version}. Later edits do not change it.
          </Muted>
          <ErrorText>{error}</ErrorText>
          <div className="flex justify-end gap-2">
            <Button type="button" onClick={close}>
              Cancel
            </Button>
            <Button variant="primary" type="submit" busy={busy}>
              Create link
            </Button>
          </div>
        </form>
      )}
    </Modal>
  );
}
