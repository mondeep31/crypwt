'use client';

import { ORG_ROLES, type OrgMembersResponse, type OrgRole } from '@crypwt/shared';
import { useRouter } from 'next/navigation';
import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { useConfirm } from '@/components/dialog';
import {
  Avatar,
  Badge,
  Button,
  Callout,
  ErrorText,
  Input,
  Muted,
  PageHeader,
  Panel,
  RevealOnce,
  Select,
} from '@/components/ui';
import { useOrg, useOrgs } from '@/lib/org-context';
import { api, errorMessage, useUnlocked } from '@/lib/vault-context';

export default function OrgMembersPage() {
  const org = useOrg();
  const { refresh } = useOrgs();
  const { vault, account } = useUnlocked();
  const confirm = useConfirm();
  const router = useRouter();
  const [data, setData] = useState<OrgMembersResponse>();
  const [email, setEmail] = useState('');
  const [role, setRole] = useState<OrgRole>('member');
  const [inviteUrl, setInviteUrl] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const isOwner = org.role === 'owner';

  const load = useCallback(() => {
    // Only owners can list who belongs to the org.
    if (!isOwner) return;
    api.orgs.members(org.id).then(setData, (e) => setError(errorMessage(e)));
  }, [org.id, isOwner]);
  useEffect(load, [load]);

  /** Runs an action and reloads the list, unless the action took us out of the org. */
  async function run(action: () => Promise<void | 'gone'>) {
    setBusy(true);
    setError('');
    setNotice('');
    let gone = false;
    try {
      gone = (await action()) === 'gone';
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
      if (!gone) load();
    }
  }

  // An org keeps at least one owner, so the last one cannot leave or be demoted.
  const owners = data?.members.filter((m) => m.role === 'owner').length ?? org.ownerCount;
  const lastOwner = (role: OrgRole) => role === 'owner' && owners <= 1;

  const add = (event: FormEvent) => {
    event.preventDefault();
    setInviteUrl('');
    void run(async () => {
      const result = await api.orgs.addMember(org.id, { email, role });
      if (result.outcome === 'added') setNotice(`${result.email} joined as ${result.role}.`);
      else if (result.emailed)
        setNotice(`${result.email} has no account yet. An invite was emailed.`);
      else setInviteUrl(result.inviteUrl ?? '');
      setEmail('');
      await refresh();
    });
  };

  const remove = async (userId: string, memberEmail: string, projectCount: number) => {
    const leaving = userId === account.id;
    const ok = await confirm({
      title: leaving ? `Leave ${org.name}?` : `Remove ${memberEmail} from ${org.name}?`,
      body:
        projectCount > 0
          ? `${leaving ? 'You' : 'They'} also lose access to ${projectCount} ${projectCount === 1 ? 'project' : 'projects'} here. Those project keys are replaced, so change any secret ${leaving ? 'you have' : 'they have'} seen.`
          : undefined,
      confirmLabel: leaving ? 'Leave organization' : 'Remove',
      danger: true,
    });
    if (!ok) return;
    void run(async () => {
      await api.orgs.removeMember(org.id, userId);
      if (leaving) {
        // Navigate away first, so the page never renders an org we just left.
        router.replace('/projects');
        await refresh();
        return 'gone';
      }
      await refresh();
      // Replaces keys of projects this browser owns; others rotate when their owners are online.
      const { rotated } = await vault.maintain();
      setNotice(
        `${memberEmail} was removed.${rotated.length > 0 ? ` Replaced the key of ${rotated.length} project(s).` : ''}`,
      );
    });
  };

  if (!isOwner) {
    return (
      <div className="space-y-6">
        <PageHeader title="Members" />
        <Muted>
          Only owners of {org.name} can see who belongs to it. To leave it, go to its settings.
        </Muted>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Members"
        description={
          <>
            Org owners manage every project in {org.name}. Members can create projects and see the
            ones they are added to. Reading secrets always needs project membership.
          </>
        }
      />

      {isOwner && (
        <Panel className="p-4">
          <form onSubmit={add} className="space-y-2">
            <p className="text-[13px] font-semibold">Add to {org.name}</p>
            <div className="grid gap-2 sm:grid-cols-[1fr_8rem_auto]">
              <Input
                type="email"
                required
                aria-label="Email address"
                placeholder="name@example.com"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
              />
              <Select
                aria-label="Role"
                value={role}
                onChange={(e) => setRole(e.target.value as OrgRole)}
              >
                {ORG_ROLES.map((candidate) => (
                  <option key={candidate} value={candidate}>
                    {candidate[0]!.toUpperCase() + candidate.slice(1)}
                  </option>
                ))}
              </Select>
              <Button variant="primary" type="submit" busy={busy}>
                Add
              </Button>
            </div>
          </form>
        </Panel>
      )}

      <ErrorText>{error}</ErrorText>
      {notice && <Callout tone="ok">{notice}</Callout>}
      {inviteUrl && (
        <RevealOnce
          title="Invite link"
          value={inviteUrl}
          note="No account uses this address yet. Send them this link; it expires in 14 days."
        />
      )}

      {isOwner && owners <= 1 && (
        <Muted>
          You are the only owner of {org.name}, so you cannot leave it.{' '}
          {data && data.members.length > 1
            ? 'Make another member owner first.'
            : org.projectCount > 0
              ? 'Add another owner, or delete its projects and then the organization.'
              : 'Add another owner, or delete the organization in its settings.'}
        </Muted>
      )}
      {data && (
        <Panel className="divide-y divide-line">
          {data.members.map((member) => {
            const self = member.userId === account.id;
            const last = lastOwner(member.role);
            return (
              <div
                key={member.userId}
                className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 px-4 py-3"
              >
                <div className="flex min-w-0 items-center gap-3">
                  <Avatar name={member.email} />
                  <div className="min-w-0">
                    <p className="flex items-center gap-2 font-semibold">
                      <span className="truncate">{member.email}</span>
                      {self && <Badge>you</Badge>}
                    </p>
                    <p className="text-[12px] text-faint">
                      {member.projectCount} {member.projectCount === 1 ? 'project' : 'projects'}
                    </p>
                  </div>
                </div>
                <div className="flex shrink-0 items-center gap-3 text-[13px] text-muted">
                  {isOwner && !self ? (
                    <Select
                      aria-label={`Role of ${member.email}`}
                      className="h-8 w-28 text-[13px]"
                      value={member.role}
                      disabled={busy || last}
                      title={last ? 'The only owner. Make someone else owner first.' : undefined}
                      onChange={(e) =>
                        void run(async () => {
                          await api.orgs.setMemberRole(
                            org.id,
                            member.userId,
                            e.target.value as OrgRole,
                          );
                          setNotice(`${member.email} is now ${e.target.value}.`);
                        })
                      }
                    >
                      {ORG_ROLES.map((candidate) => (
                        <option key={candidate} value={candidate}>
                          {candidate[0]!.toUpperCase() + candidate.slice(1)}
                        </option>
                      ))}
                    </Select>
                  ) : (
                    <Badge tone={member.role === 'owner' ? 'accent' : 'neutral'}>
                      {member.role[0]!.toUpperCase() + member.role.slice(1)}
                    </Badge>
                  )}
                  {(self || isOwner) && (
                    <Button
                      variant="ghost"
                      className="hover:text-danger"
                      disabled={busy || last}
                      title={last ? 'The only owner. Make someone else owner first.' : undefined}
                      onClick={() => void remove(member.userId, member.email, member.projectCount)}
                    >
                      {self ? 'Leave' : 'Remove'}
                    </Button>
                  )}
                </div>
              </div>
            );
          })}
          {data.invites.map((invite) => (
            <div key={invite.id} className="flex items-center justify-between gap-4 px-4 py-3">
              <p className="flex min-w-0 items-center gap-2 text-muted">
                <span className="truncate">{invite.email}</span>
                {new Date(invite.expiresAt).getTime() <= Date.now() ? (
                  <Badge tone="warn" title="The link no longer works. Cancel and add them again.">
                    expired
                  </Badge>
                ) : (
                  <Badge>invited</Badge>
                )}
              </p>
              <div className="flex shrink-0 items-center gap-3 text-[13px] text-muted">
                <Badge>{invite.role[0]!.toUpperCase() + invite.role.slice(1)}</Badge>
                {isOwner && (
                  <Button
                    variant="ghost"
                    className="hover:text-danger"
                    disabled={busy}
                    onClick={() => void run(() => api.orgs.revokeInvite(org.id, invite.id))}
                  >
                    Cancel
                  </Button>
                )}
              </div>
            </div>
          ))}
        </Panel>
      )}
    </div>
  );
}
