'use client';

import { useRouter } from 'next/navigation';
import { useState, type FormEvent } from 'react';
import { useConfirm } from '@/components/dialog';
import { OrgSecuritySection } from '@/components/org-security';
import { OrgTemplatesSection } from '@/components/org-templates';
import { OrgWebhooksSection } from '@/components/org-webhooks';
import {
  Button,
  ErrorText,
  Field,
  Input,
  Muted,
  PageHeader,
  Panel,
  Section,
} from '@/components/ui';
import { useOrg, useOrgs } from '@/lib/org-context';
import { api, errorMessage, useUnlocked } from '@/lib/vault-context';

export default function OrgSettingsPage() {
  const org = useOrg();
  const { refresh } = useOrgs();
  const { account } = useUnlocked();
  const confirm = useConfirm();
  const router = useRouter();
  const [name, setName] = useState(org.name);
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState('');
  const isOwner = org.role === 'owner';
  // An org keeps at least one owner, so its last owner cannot leave.
  const lastOwner = isOwner && org.ownerCount <= 1;

  async function attempt(action: () => Promise<void>) {
    setError('');
    try {
      await action();
    } catch (caught) {
      setError(errorMessage(caught));
    }
  }

  async function rename(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setSaved(false);
    await attempt(async () => {
      await api.orgs.update(org.id, { name: name.trim() });
      await refresh();
      setSaved(true);
    });
    setBusy(false);
  }

  async function leave() {
    const ok = await confirm({
      title: `Leave ${org.name}?`,
      body: 'You also lose access to every project you are in here.',
      confirmLabel: 'Leave organization',
      danger: true,
    });
    if (!ok) return;
    await attempt(async () => {
      await api.orgs.removeMember(org.id, account.id);
      // Navigate away first, so the page never renders an org we just left.
      router.replace('/projects');
      await refresh();
    });
  }

  async function remove() {
    const ok = await confirm({
      title: `Delete ${org.name}?`,
      body: 'Only an organization without projects can be deleted.',
      confirmLabel: 'Delete organization',
      danger: true,
      typeToConfirm: org.name,
    });
    if (!ok) return;
    await attempt(async () => {
      await api.orgs.remove(org.id);
      router.replace('/projects');
      await refresh();
    });
  }

  return (
    <div className="space-y-10">
      <PageHeader title="Organization settings" />
      <ErrorText>{error}</ErrorText>

      {isOwner && !org.personal && (
        <Section title="General">
          <Panel className="p-4">
            <form onSubmit={rename} className="space-y-4">
              <Field label="Name">
                <Input
                  required
                  maxLength={80}
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                />
              </Field>
              <div className="flex items-center justify-end gap-3">
                {saved && name.trim() === org.name && (
                  <span className="text-[12px] text-ok">Saved</span>
                )}
                <Button
                  variant="primary"
                  type="submit"
                  busy={busy}
                  disabled={name.trim() === org.name}
                >
                  Save changes
                </Button>
              </div>
            </form>
          </Panel>
        </Section>
      )}

      <OrgSecuritySection />
      <OrgTemplatesSection orgId={org.id} canEdit={isOwner} />
      {isOwner && !org.personal && <OrgWebhooksSection orgId={org.id} />}

      {org.personal ? (
        <Section title="Personal vault">
          <Panel className="p-4">
            <Muted>
              Only you can open this organization. It cannot be shared, renamed or deleted, and it
              is removed with your account. One-time share links still work for its secrets.
            </Muted>
          </Panel>
        </Section>
      ) : (
        <Section title={isOwner ? 'Danger zone' : 'Membership'}>
          <Panel className="divide-y divide-line border-danger/30">
            <div className="flex flex-wrap items-center justify-between gap-4 p-4">
              <div>
                <p className="font-semibold">Leave this organization</p>
                <Muted>
                  {!lastOwner
                    ? 'You are removed from its projects too.'
                    : org.memberCount > 1
                      ? 'You are its only owner. Make another member owner first, on the Members page.'
                      : org.projectCount > 0
                        ? 'You are its only member. Add another owner, or delete its projects and then the organization.'
                        : 'You are its only member. Add another owner, or delete the organization below.'}
                </Muted>
              </div>
              <Button variant="danger" disabled={lastOwner} onClick={() => void leave()}>
                Leave
              </Button>
            </div>
            {isOwner && (
              <div className="flex flex-wrap items-center justify-between gap-4 p-4">
                <div>
                  <p className="font-semibold">Delete this organization</p>
                  <Muted>
                    {org.projectCount > 0
                      ? `Delete its ${org.projectCount} project(s) first.`
                      : 'It has no projects, so it can be deleted.'}
                  </Muted>
                </div>
                <Button
                  variant="danger"
                  disabled={org.projectCount > 0}
                  onClick={() => void remove()}
                >
                  Delete
                </Button>
              </div>
            )}
          </Panel>
        </Section>
      )}
    </div>
  );
}
