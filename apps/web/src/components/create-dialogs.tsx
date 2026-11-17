'use client';

import type { Org } from '@crypwt/shared';
import { useRouter } from 'next/navigation';
import { useState, type FormEvent } from 'react';
import { orgPath, projectPath, useOrgs } from '@/lib/org-context';
import { api, errorMessage, useUnlocked } from '@/lib/vault-context';
import { Modal } from './dialog';
import { Button, ErrorText, Field, Input } from './ui';

export function NewOrgDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { refresh } = useOrgs();
  const router = useRouter();
  const [name, setName] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  /** Reopening the dialog starts clean rather than showing the last attempt. */
  const close = () => {
    setName('');
    setError('');
    onClose();
  };

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      const org = await api.orgs.create({ name: name.trim() });
      await refresh();
      close();
      router.push(orgPath(org.id));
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
      title="New organization"
      description="Organizations group projects. You will be its owner."
    >
      <form onSubmit={submit} className="space-y-4">
        <Field label="Name">
          <Input
            required
            autoFocus
            maxLength={80}
            placeholder="Acme Inc."
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
        </Field>
        <ErrorText>{error}</ErrorText>
        <div className="flex justify-end gap-2">
          <Button type="button" onClick={close}>
            Cancel
          </Button>
          <Button variant="primary" type="submit" busy={busy}>
            Create organization
          </Button>
        </div>
      </form>
    </Modal>
  );
}

export function NewProjectDialog({
  org,
  open,
  onClose,
}: {
  org: Org;
  open: boolean;
  onClose: () => void;
}) {
  const { vault } = useUnlocked();
  const { refresh } = useOrgs();
  const router = useRouter();
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  /** Reopening the dialog starts clean rather than showing the last attempt. */
  const close = () => {
    setName('');
    setDescription('');
    setError('');
    onClose();
  };

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      const project = await vault.createProject(org.id, name.trim(), description.trim());
      await refresh();
      close();
      router.push(projectPath(project));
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
      title="New project"
      description={
        <>
          In <span className="text-fg">{org.name}</span>. You will be the project owner; its key is
          created in this browser.
        </>
      }
    >
      <form onSubmit={submit} className="space-y-4">
        <Field label="Name">
          <Input
            required
            autoFocus
            maxLength={80}
            placeholder="backend"
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
        </Field>
        <Field label="Description" hint="optional">
          <Input
            maxLength={280}
            placeholder="Production credentials for the API"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
          />
        </Field>
        <ErrorText>{error}</ErrorText>
        <div className="flex justify-end gap-2">
          <Button type="button" onClick={close}>
            Cancel
          </Button>
          <Button variant="primary" type="submit" busy={busy}>
            Create project
          </Button>
        </div>
      </form>
    </Modal>
  );
}
