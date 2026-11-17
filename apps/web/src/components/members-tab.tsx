'use client';

import { fingerprint, fromBase64Url } from '@crypwt/crypto';
import {
  ASSIGNABLE_ROLES,
  canManageProject,
  type AssignableRole,
  type AuditEntry,
  type Member,
  type MembersResponse,
  type Project,
} from '@crypwt/shared';
import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { api, errorMessage, useUnlocked } from '@/lib/vault-context';
import { useConfirm } from './dialog';
import { ActivityIcon } from './icons';
import {
  Avatar,
  Badge,
  Button,
  Callout,
  EmptyState,
  ErrorText,
  Input,
  Muted,
  Panel,
  RevealOnce,
  Select,
  timeAgo,
} from './ui';

const ROLE_HELP: Record<AssignableRole, string> = {
  owner: 'reads, writes and manages members',
  editor: 'reads and writes secrets',
  viewer: 'reads secrets',
};

export function MembersTab({ project, onChanged }: { project: Project; onChanged: () => void }) {
  const { vault, account } = useUnlocked();
  const confirm = useConfirm();
  const [data, setData] = useState<MembersResponse>();
  const [email, setEmail] = useState('');
  const [role, setRole] = useState<AssignableRole>('viewer');
  const [inviteUrl, setInviteUrl] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const canManage = canManageProject(project.role, project.orgRole);
  // Only a project owner holding the key can hand it over or replace it.
  const canHandOver =
    project.access === 'member' && project.status === 'active' && project.role === 'owner';
  // A project keeps at least one owner who holds the key; that last one cannot leave or step down.
  const keyedOwners =
    data?.members.filter((m) => m.role === 'owner' && m.status === 'active').length ?? 0;
  const isLastKeyedOwner = (member: Member) =>
    member.role === 'owner' && member.status === 'active' && keyedOwners <= 1;
  const LAST_OWNER_HINT = 'The last owner holding the key. Make someone else owner first.';

  const load = useCallback(() => {
    api.members.list(project.id).then(setData, (e) => setError(errorMessage(e)));
  }, [project.id]);
  useEffect(load, [load]);

  /** Runs an action and reloads the list, unless the action ended our access to it. */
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

  const share = (event: FormEvent) => {
    event.preventDefault();
    setInviteUrl('');
    void run(async () => {
      const result = await api.members.share(project.id, { email, role });
      if (result.outcome === 'shared') {
        const keyed =
          canHandOver &&
          // This browser holds the key, so the recipient gets it right away. Only this grant
          // is confirmed: agent shares elsewhere keep waiting for their own approval.
          (
            await vault.fulfilKeyRequests(
              async (r) => r.projectId === project.id && r.email === result.email,
            )
          ).fulfilled.some((r) => r.projectId === project.id && r.email === result.email);
        if (keyed) {
          setNotice(`${result.email} now has access as ${result.role}.`);
        } else {
          setNotice(
            `${result.email} was added as ${result.role}. They can read secrets once a project owner is next online.`,
          );
        }
      } else if (result.emailed) {
        setNotice(`${result.email} has no account yet. An invite was emailed.`);
      } else {
        setInviteUrl(result.inviteUrl ?? '');
      }
      setEmail('');
      onChanged();
    });
  };

  const changeRole = (userId: string, memberEmail: string, next: AssignableRole) =>
    void run(async () => {
      await api.members.setRole(project.id, userId, next);
      setNotice(`${memberEmail} is now ${next}.`);
    });

  const remove = async (userId: string, memberEmail: string) => {
    const leaving = userId === account.id;
    const ok = await confirm({
      title: leaving ? `Leave ${project.name}?` : `Remove ${memberEmail}?`,
      body: leaving
        ? 'You will lose access to its secrets. A project owner can add you back.'
        : 'They lose access at once and the project key is replaced. Change any secret they have seen.',
      confirmLabel: leaving ? 'Leave project' : 'Remove',
      danger: true,
    });
    if (!ok) return;
    void run(async () => {
      await api.members.remove(project.id, userId);
      if (leaving) {
        onChanged();
        return 'gone';
      }
      if (canHandOver) {
        // Replaces the project key so the removed member's copy opens nothing new.
        await vault.maintain();
        setNotice(
          `${memberEmail} was removed and the project key replaced. Change any secret they have seen.`,
        );
      } else {
        setNotice(
          `${memberEmail} was removed. The key is replaced when a project owner is next online.`,
        );
      }
      onChanged();
    });
  };

  return (
    <div className="space-y-5">
      {canManage && (
        <Panel className="p-4">
          <form onSubmit={share} className="space-y-2">
            <p className="text-[13px] font-semibold">Add someone</p>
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
                onChange={(e) => setRole(e.target.value as AssignableRole)}
              >
                {ASSIGNABLE_ROLES.map((candidate) => (
                  <option key={candidate} value={candidate}>
                    {candidate[0]!.toUpperCase() + candidate.slice(1)}
                  </option>
                ))}
              </Select>
              <Button variant="primary" type="submit" busy={busy}>
                Share
              </Button>
            </div>
            <p className="text-[12px] text-faint">
              {role[0]!.toUpperCase() + role.slice(1)} {ROLE_HELP[role]}. They also join the
              organization as a member.
            </p>
          </form>
        </Panel>
      )}
      {canManage && !canHandOver && (
        <Callout>
          {project.access !== 'member'
            ? 'You are not a member of this project, so you cannot hand over its key.'
            : project.status !== 'active'
              ? 'You do not hold the key to this project yet, so you cannot hand it over.'
              : 'Only project owners can hand over the key.'}{' '}
          People you add get access once one of its owners is next online.
        </Callout>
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

      {data?.members.some((m) => m.userId === account.id && isLastKeyedOwner(m)) && (
        <Muted>
          You are the only owner holding this project&apos;s key, so you cannot leave it yet.{' '}
          {data.members.length > 1
            ? 'Make another member owner first, and leave once they hold the key.'
            : 'Share it with someone as owner first, or delete the project in Settings.'}
        </Muted>
      )}
      {data && (
        <Panel className="divide-y divide-line">
          {data.members.map((member) => {
            const self = member.userId === account.id;
            const lastOwner = isLastKeyedOwner(member);
            return (
              <div
                key={member.userId}
                className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 px-4 py-3"
              >
                <div className="flex min-w-0 items-center gap-3">
                  <Avatar name={member.email} />
                  <div className="min-w-0">
                    <p className="flex flex-wrap items-center gap-2 font-semibold">
                      <span className="truncate">{member.email}</span>
                      {self && <Badge>you</Badge>}
                      {member.status === 'pending_key' && <Badge tone="warn">awaiting key</Badge>}
                      {member.grantedVia === 'mcp' && <Badge>via agent</Badge>}
                    </p>
                    <p className="font-mono text-[11px] text-faint" title="Public key fingerprint">
                      {fingerprint(fromBase64Url(member.publicKey))}
                    </p>
                  </div>
                </div>
                <div className="flex shrink-0 items-center gap-3 text-[13px] text-muted">
                  {canManage && !self ? (
                    <Select
                      aria-label={`Role of ${member.email}`}
                      className="h-8 w-28 text-[13px]"
                      value={member.role}
                      disabled={busy || lastOwner}
                      title={lastOwner ? LAST_OWNER_HINT : undefined}
                      onChange={(e) =>
                        changeRole(member.userId, member.email, e.target.value as AssignableRole)
                      }
                    >
                      {ASSIGNABLE_ROLES.map((candidate) => (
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
                  {(self || canManage) && (
                    <Button
                      variant="ghost"
                      className="hover:text-danger"
                      disabled={busy || lastOwner}
                      title={
                        lastOwner
                          ? `${LAST_OWNER_HINT}${self ? ' Or delete the project in Settings.' : ''}`
                          : undefined
                      }
                      onClick={() => void remove(member.userId, member.email)}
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
              <div className="flex min-w-0 items-center gap-3">
                <span className="flex size-7 shrink-0 items-center justify-center rounded-md border border-dashed border-line-strong text-faint">
                  @
                </span>
                <p className="flex min-w-0 items-center gap-2 text-muted">
                  <span className="truncate">{invite.email}</span>
                  {new Date(invite.expiresAt).getTime() <= Date.now() ? (
                    <Badge tone="warn" title="The link no longer works. Cancel and share again.">
                      expired
                    </Badge>
                  ) : (
                    <Badge>invited</Badge>
                  )}
                </p>
              </div>
              <div className="flex shrink-0 items-center gap-3 text-[13px] text-muted">
                <Badge>{invite.role[0]!.toUpperCase() + invite.role.slice(1)}</Badge>
                {canManage && (
                  <Button
                    variant="ghost"
                    className="hover:text-danger"
                    disabled={busy}
                    onClick={() => void run(() => api.members.revokeInvite(project.id, invite.id))}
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

export function AuditList({ entries }: { entries: AuditEntry[] }) {
  if (entries.length === 0) {
    return <EmptyState icon={<ActivityIcon />} title="Nothing yet" />;
  }
  return (
    <Panel className="divide-y divide-line">
      {entries.map((entry) => (
        <div
          key={entry.id}
          className="grid gap-x-4 gap-y-0.5 px-4 py-2.5 text-[13px] sm:grid-cols-[1fr_auto]"
        >
          <p className="min-w-0 truncate">
            <span className="font-mono text-[12px]">{entry.action}</span>
            {entry.projectName && <span className="text-muted"> in {entry.projectName}</span>}
            {entry.target && <span className="text-muted"> · {entry.target}</span>}
          </p>
          <p
            className="text-muted sm:text-right"
            title={new Date(entry.createdAt).toLocaleString()}
          >
            {entry.actorEmail ?? 'deleted user'} · {entry.via} · {timeAgo(entry.createdAt)}
          </p>
        </div>
      ))}
    </Panel>
  );
}

export function ActivityTab({ project }: { project: Project }) {
  const [entries, setEntries] = useState<AuditEntry[]>();
  const [error, setError] = useState('');

  useEffect(() => {
    api.projects.audit(project.id).then(
      (r) => setEntries(r.entries),
      (e) => setError(errorMessage(e)),
    );
  }, [project.id]);

  if (error) return <ErrorText>{error}</ErrorText>;
  if (!entries) return <Muted>Loading</Muted>;
  return <AuditList entries={entries} />;
}
