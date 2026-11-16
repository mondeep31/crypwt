'use client';

import { fingerprint, fromBase64Url } from '@crypwt/crypto';
import {
  ASSIGNABLE_ROLES,
  canManageRole,
  roleAtLeast,
  type AssignableRole,
  type AuditEntry,
  type MembersResponse,
  type Project,
} from '@crypwt/shared';
import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { api, errorMessage, useUnlocked } from '@/lib/vault-context';
import { Badge, Button, ErrorText, Input, Muted, Panel, RevealOnce, Select } from './ui';

export function MembersTab({ project, onChanged }: { project: Project; onChanged: () => void }) {
  const { vault, account } = useUnlocked();
  const [data, setData] = useState<MembersResponse>();
  const [email, setEmail] = useState('');
  const [role, setRole] = useState<AssignableRole>('viewer');
  const [inviteUrl, setInviteUrl] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const canManage = project.status === 'active' && roleAtLeast(project.role, 'admin');
  const grantable = ASSIGNABLE_ROLES.filter((candidate) => canManageRole(project.role, candidate));

  const load = useCallback(() => {
    api.members.list(project.id).then(setData, (e) => setError(errorMessage(e)));
  }, [project.id]);
  useEffect(load, [load]);

  async function run(action: () => Promise<void>) {
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await action();
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
      load();
    }
  }

  const share = (event: FormEvent) => {
    event.preventDefault();
    setInviteUrl('');
    void run(async () => {
      const result = await api.members.share(project.id, { email, role });
      if (result.outcome === 'shared') {
        // This browser holds the key, so the recipient gets it right away.
        await vault.fulfilKeyRequests(async () => true);
        setNotice(`${result.email} now has access.`);
      } else if (result.emailed) {
        setNotice(`${result.email} has no account yet. An invite was emailed.`);
      } else {
        setInviteUrl(result.inviteUrl ?? '');
      }
      setEmail('');
    });
  };

  const remove = (userId: string, memberEmail: string) => {
    const leaving = userId === account.id;
    if (
      !window.confirm(
        leaving ? `Leave "${project.name}"?` : `Remove ${memberEmail} from "${project.name}"?`,
      )
    )
      return;
    void run(async () => {
      await api.members.remove(project.id, userId);
      if (leaving) return onChanged();
      // Replaces the project key so the removed member's copy opens nothing new.
      await vault.maintain();
      setNotice(
        `${memberEmail} was removed and the project key replaced. Change any secret they have seen.`,
      );
      onChanged();
    });
  };

  return (
    <div className="space-y-4">
      {canManage && (
        <form onSubmit={share} className="flex flex-wrap gap-2">
          <Input
            type="email"
            required
            placeholder="Email address"
            className="min-w-52 flex-1"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
          />
          <Select
            className="w-28"
            value={role}
            onChange={(e) => setRole(e.target.value as AssignableRole)}
          >
            {grantable.map((candidate) => (
              <option key={candidate} value={candidate}>
                {candidate}
              </option>
            ))}
          </Select>
          <Button variant="primary" type="submit" busy={busy}>
            Share
          </Button>
        </form>
      )}
      <ErrorText>{error}</ErrorText>
      {notice && <Muted>{notice}</Muted>}
      {inviteUrl && (
        <RevealOnce
          title="Invite link"
          value={inviteUrl}
          note="No account uses this address yet. Send them this link; it expires in 14 days."
        />
      )}

      {data && (
        <Panel className="divide-y divide-line">
          {data.members.map((member) => {
            const self = member.userId === account.id;
            const removable = self
              ? member.role !== 'owner'
              : canManage && canManageRole(project.role, member.role);
            return (
              <div
                key={member.userId}
                className="flex items-center justify-between gap-4 px-4 py-3"
              >
                <div className="min-w-0">
                  <p className="flex items-center gap-2 truncate font-semibold">
                    {member.email}
                    {member.status === 'pending_key' && <Badge tone="warn">awaiting key</Badge>}
                    {member.grantedVia === 'mcp' && <Badge>via agent</Badge>}
                  </p>
                  <p className="font-mono text-[11px] text-faint" title="Public key fingerprint">
                    {fingerprint(fromBase64Url(member.publicKey))}
                  </p>
                </div>
                <div className="flex shrink-0 items-center gap-4 text-[13px] text-muted">
                  {member.role}
                  {removable && (
                    <Button
                      variant="ghost"
                      className="hover:text-danger"
                      disabled={busy}
                      onClick={() => remove(member.userId, member.email)}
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
              <p className="flex items-center gap-2 truncate text-muted">
                {invite.email}
                <Badge>invited</Badge>
              </p>
              <div className="flex shrink-0 items-center gap-4 text-[13px] text-muted">
                {invite.role}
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
  if (!entries) return null;
  if (entries.length === 0) return <Muted>Nothing yet.</Muted>;
  return (
    <Panel className="divide-y divide-line">
      {entries.map((entry) => (
        <div key={entry.id} className="grid grid-cols-[1fr_auto] gap-x-4 px-4 py-2.5 text-[13px]">
          <p className="truncate">
            <span className="font-mono text-[12px]">{entry.action}</span>
            {entry.target && <span className="text-muted"> {entry.target}</span>}
          </p>
          <p className="text-right text-muted">
            {entry.actorEmail ?? 'deleted user'} · {entry.via} ·{' '}
            {new Date(entry.createdAt).toLocaleString()}
          </p>
        </div>
      ))}
    </Panel>
  );
}
