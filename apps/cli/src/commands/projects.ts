import { fingerprint, fromBase64Url } from '@crypwt/crypto';
import { ASSIGNABLE_ROLES, type AssignableRole } from '@crypwt/shared';
import type { Command } from 'commander';
import { CliError, confirm, info, out, table } from '../prompt';
import { findProject, openApi, openVault } from '../session';
import { readConfig, writeConfig } from '../store';

const projectOf = (program: Command) => program.opts<{ project?: string }>().project;

export function registerProjectCommands(program: Command): void {
  const project = program.command('project').description('projects');

  project
    .command('list')
    .alias('ls')
    .description('list projects you can access')
    .action(async () => {
      const { api } = await openApi();
      const { projects } = await api.projects.list();
      const current = readConfig().project?.id;
      out(
        table(
          projects.map((p) => [
            p.id === current ? '*' : '',
            p.name,
            p.role,
            p.status === 'active' ? '' : 'awaiting key',
            String(p.secretCount),
            String(p.memberCount),
          ]),
          ['', 'NAME', 'ROLE', 'STATE', 'SECRETS', 'MEMBERS'],
        ),
      );
    });

  project
    .command('create <name>')
    .description('create a project and select it')
    .option('-d, --description <text>')
    .action(async (name: string, opts: { description?: string }) => {
      const vault = await openVault();
      const created = await vault.createProject(name, opts.description);
      writeConfig({ ...readConfig(), project: { id: created.id, name: created.name } });
      info(`Created and selected "${created.name}".`);
    });

  project
    .command('use <name>')
    .description('select the project later commands act on')
    .action(async (name: string) => {
      const { api } = await openApi();
      const found = await findProject(api, name);
      writeConfig({ ...readConfig(), project: { id: found.id, name: found.name } });
      info(`Using "${found.name}".`);
    });

  project
    .command('delete <name>')
    .description('delete a project and every secret in it')
    .option('-y, --yes', 'do not ask')
    .action(async (name: string, opts: { yes?: boolean }) => {
      const { api } = await openApi();
      const found = await findProject(api, name);
      if (
        !opts.yes &&
        !(await confirm(`Delete "${found.name}" and its ${found.secretCount} secret(s)?`))
      ) {
        throw new CliError('not deleted');
      }
      await api.projects.remove(found.id);
      const config = readConfig();
      if (config.project?.id === found.id) writeConfig({ ...config, project: undefined });
      info(`Deleted "${found.name}".`);
    });

  program
    .command('members')
    .description('who has access to the project')
    .action(async () => {
      const { api } = await openApi();
      const found = await findProject(api, projectOf(program));
      const { members, invites } = await api.members.list(found.id);
      out(
        table(
          [
            ...members.map((m) => [
              m.email,
              m.role,
              m.status === 'active' ? 'active' : 'awaiting key',
              fingerprint(fromBase64Url(m.publicKey)),
            ]),
            ...invites.map((i) => [i.email, i.role, 'invited', '']),
          ],
          ['EMAIL', 'ROLE', 'STATE', 'KEY FINGERPRINT'],
        ),
      );
    });

  program
    .command('share <email>')
    .description('give an email address access to the project')
    .option('-r, --role <role>', ASSIGNABLE_ROLES.join(' | '), 'viewer')
    .action(async (email: string, opts: { role: string }) => {
      if (!(ASSIGNABLE_ROLES as readonly string[]).includes(opts.role)) {
        throw new CliError(`role must be one of: ${ASSIGNABLE_ROLES.join(', ')}`);
      }
      const vault = await openVault();
      const found = await findProject(vault.api, projectOf(program));
      const result = await vault.api.members.share(found.id, {
        email,
        role: opts.role as AssignableRole,
      });
      if (result.outcome === 'shared') {
        // This client holds the key, so the handover happens right away.
        await vault.fulfilKeyRequests(async () => true);
        info(`Shared "${found.name}" with ${result.email} as ${result.role}.`);
      } else if (result.emailed) {
        info(`${result.email} has no account yet. An invite was emailed.`);
      } else {
        info(`${result.email} has no account yet. Send them this link:`);
        out(result.inviteUrl!);
      }
    });

  program
    .command('unshare <email>')
    .description('remove access to the project')
    .action(async (email: string) => {
      const vault = await openVault();
      const found = await findProject(vault.api, projectOf(program));
      const { members, invites } = await vault.api.members.list(found.id);
      const address = email.trim().toLowerCase();
      const member = members.find((m) => m.email === address);
      const invite = invites.find((i) => i.email === address);
      if (member) {
        await vault.api.members.remove(found.id, member.userId);
        const { rotated } = await vault.maintain();
        info(`Removed ${address} from "${found.name}".`);
        if (rotated.length > 0) {
          info('The project key was replaced. Change any secret this person has seen.');
        }
      } else if (invite) {
        await vault.api.members.revokeInvite(found.id, invite.id);
        info(`Cancelled the invite for ${address}.`);
      } else {
        throw new CliError(`${address} has no access to "${found.name}"`);
      }
    });

  program
    .command('audit')
    .description('recent activity in the project')
    .action(async () => {
      const { api } = await openApi();
      const found = await findProject(api, projectOf(program));
      const { entries } = await api.projects.audit(found.id);
      out(
        table(
          entries.map((e) => [
            e.createdAt.replace('T', ' ').slice(0, 19),
            e.actorEmail ?? '-',
            e.via,
            e.action,
            e.target ?? '',
          ]),
          ['TIME (UTC)', 'ACTOR', 'VIA', 'ACTION', 'TARGET'],
        ),
      );
    });
}
