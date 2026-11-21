import type { AdminUser, ApiClient } from '@crypwt/shared';
import type { Command } from 'commander';
import { CliError, confirm, info, out, table } from '../prompt';
import { openApi } from '../session';

async function findUser(api: ApiClient, email: string): Promise<AdminUser> {
  const wanted = email.trim().toLowerCase();
  const found = (await api.admin.users()).users.find((u) => u.email === wanted);
  if (!found) throw new CliError(`no account for ${email}`);
  return found;
}

const day = (iso: string | null) => (iso ? iso.slice(0, 10) : '-');

export function registerAdminCommands(program: Command): void {
  const admin = program
    .command('admin')
    .description('manage accounts on this instance (instance admin)');

  admin
    .command('users')
    .description('every account on the instance')
    .action(async () => {
      const { api } = await openApi();
      const { users } = await api.admin.users();
      out(
        table(
          users.map((u) => [
            u.email,
            u.disabledAt ? 'disabled' : 'active',
            u.isAdmin ? 'admin' : '',
            u.totpEnabled || u.passkeys > 0 ? 'yes' : 'no',
            String(u.orgs),
            String(u.projects),
            day(u.lastActiveAt),
          ]),
          ['EMAIL', 'STATE', 'ROLE', '2FA', 'ORGS', 'PROJECTS', 'LAST ACTIVE'],
        ),
      );
    });

  admin
    .command('disable <email>')
    .description('block sign-in and API tokens, and end every session')
    .action(async (email: string) => {
      const { api } = await openApi();
      const user = await findUser(api, email);
      await api.admin.disableUser(user.id);
      info(`Disabled ${user.email}. Their sessions have ended; their tokens are refused.`);
    });

  admin
    .command('enable <email>')
    .description('allow a disabled account to sign in again')
    .action(async (email: string) => {
      const { api } = await openApi();
      const user = await findUser(api, email);
      await api.admin.enableUser(user.id);
      info(`Enabled ${user.email}.`);
    });

  admin
    .command('delete <email>')
    .description('delete an account, and the projects only they belong to')
    .option('-y, --yes', 'do not ask')
    .action(async (email: string, opts: { yes?: boolean }) => {
      const { api } = await openApi();
      const user = await findUser(api, email);
      const blockers = [...user.soleKeyedOwnerOf, ...user.soleOrgOwnerOf];
      if (blockers.length > 0) {
        throw new CliError(
          `${user.email} is the only owner of ${blockers.map((n) => `"${n}"`).join(', ')}; ` +
            'make someone else owner there first',
        );
      }
      if (!opts.yes && !(await confirm(`Delete ${user.email}? This cannot be undone.`))) {
        throw new CliError('not deleted');
      }
      await api.admin.deleteUser(user.id);
      info(`Deleted ${user.email}. Projects they held the key of will get a new key.`);
    });
}
