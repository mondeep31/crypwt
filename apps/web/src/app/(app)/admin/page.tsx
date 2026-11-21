'use client';

import type { AdminUser } from '@crypwt/shared';
import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { useConfirm } from '@/components/dialog';
import {
  Avatar,
  Badge,
  Button,
  Callout,
  EmptyState,
  ErrorText,
  Input,
  Muted,
  PageHeader,
  Panel,
  RevealOnce,
  timeAgo,
} from '@/components/ui';
import { api, errorMessage, useUnlocked } from '@/lib/vault-context';

export default function AdminPage() {
  const { account } = useUnlocked();
  const confirm = useConfirm();
  const [users, setUsers] = useState<AdminUser[]>();
  const [email, setEmail] = useState('');
  const [inviteUrl, setInviteUrl] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const load = useCallback(() => {
    api.admin.users().then(
      ({ users }) => setUsers(users),
      (e) => setError(errorMessage(e)),
    );
  }, []);
  useEffect(() => {
    if (account.isAdmin) load();
  }, [account.isAdmin, load]);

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

  if (!account.isAdmin) {
    return (
      <EmptyState title="Instance admins only">
        Ask the administrator of this crypwt instance for help with accounts.
      </EmptyState>
    );
  }

  const invite = (event: FormEvent) => {
    event.preventDefault();
    setInviteUrl('');
    void run(async () => {
      const result = await api.admin.invite(email);
      if (result.emailed) setNotice(`Invite emailed to ${result.email}.`);
      else setInviteUrl(result.inviteUrl ?? '');
      setEmail('');
    });
  };

  const disable = async (user: AdminUser) => {
    const ok = await confirm({
      title: `Disable ${user.email}?`,
      body: 'They are signed out everywhere and cannot sign in, and their API tokens stop working. Their memberships stay, so you can enable the account again later.',
      confirmLabel: 'Disable',
      danger: true,
    });
    if (!ok) return;
    void run(async () => {
      await api.admin.disableUser(user.id);
      setNotice(`${user.email} is disabled.`);
    });
  };

  const enable = (user: AdminUser) =>
    void run(async () => {
      await api.admin.enableUser(user.id);
      setNotice(`${user.email} can sign in again.`);
    });

  const remove = async (user: AdminUser) => {
    const ok = await confirm({
      title: `Delete ${user.email}?`,
      body: (
        <>
          The account is removed from every organization and project. Projects and organizations
          that only they belong to are deleted with it. Projects they held the key of get a new key;
          change any secret they have seen. This cannot be undone.
        </>
      ),
      confirmLabel: 'Delete account',
      danger: true,
      typeToConfirm: user.email,
    });
    if (!ok) return;
    void run(async () => {
      await api.admin.deleteUser(user.id);
      setNotice(`${user.email} was deleted.`);
    });
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Instance"
        description="Accounts on this crypwt instance. Admins can invite, disable and delete accounts, but cannot read anyone's secrets."
      />

      <Panel className="p-4">
        <form onSubmit={invite} className="space-y-2">
          <p className="text-[13px] font-semibold">Invite someone to register</p>
          <div className="grid gap-2 sm:grid-cols-[1fr_auto]">
            <Input
              type="email"
              required
              aria-label="Email address"
              placeholder="name@example.com"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
            <Button variant="primary" type="submit" busy={busy}>
              Invite
            </Button>
          </div>
          <Muted>Sharing a project or organization with a new address also invites it.</Muted>
        </form>
      </Panel>

      <ErrorText>{error}</ErrorText>
      {notice && <Callout tone="ok">{notice}</Callout>}
      {inviteUrl && (
        <RevealOnce
          title="Invite link"
          value={inviteUrl}
          note="Send it to the invited address. It expires in 14 days."
        />
      )}

      {users && (
        <Panel className="divide-y divide-line">
          {users.map((user) => {
            const self = user.id === account.id;
            const blockers = [...user.soleKeyedOwnerOf, ...user.soleOrgOwnerOf];
            return (
              <div
                key={user.id}
                className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 px-4 py-3"
              >
                <div className="flex min-w-0 items-center gap-3">
                  <Avatar name={user.email} />
                  <div className="min-w-0">
                    <p className="flex flex-wrap items-center gap-2 font-semibold">
                      <span className="truncate">{user.email}</span>
                      {self && <Badge>you</Badge>}
                      {user.isAdmin && <Badge tone="accent">admin</Badge>}
                      {user.disabledAt && <Badge tone="danger">disabled</Badge>}
                      {!user.totpEnabled && user.passkeys === 0 && (
                        <Badge tone="warn" title="No two-factor code or passkey">
                          no 2FA
                        </Badge>
                      )}
                    </p>
                    <p className="text-[12px] text-faint">
                      {user.orgs} {user.orgs === 1 ? 'organization' : 'organizations'} ·{' '}
                      {user.projects} {user.projects === 1 ? 'project' : 'projects'} ·{' '}
                      {user.lastActiveAt
                        ? `active ${timeAgo(user.lastActiveAt)}`
                        : user.disabledAt
                          ? `disabled ${timeAgo(user.disabledAt)}`
                          : 'not signed in'}
                    </p>
                  </div>
                </div>
                {!self && (
                  <div className="flex shrink-0 items-center gap-2">
                    {user.disabledAt ? (
                      <Button disabled={busy} onClick={() => enable(user)}>
                        Enable
                      </Button>
                    ) : (
                      <Button disabled={busy} onClick={() => void disable(user)}>
                        Disable
                      </Button>
                    )}
                    <Button
                      variant="danger"
                      disabled={busy || blockers.length > 0}
                      title={
                        blockers.length > 0
                          ? `The only owner of ${blockers.join(', ')}. Make someone else owner there first.`
                          : undefined
                      }
                      onClick={() => void remove(user)}
                    >
                      Delete
                    </Button>
                  </div>
                )}
              </div>
            );
          })}
        </Panel>
      )}
    </div>
  );
}
