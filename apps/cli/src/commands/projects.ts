import { fingerprint, fromBase64Url } from '@crypwt/crypto';
import { ASSIGNABLE_ROLES, type AssignableRole } from '@crypwt/shared';
import type { Command } from 'commander';
import { CliError, confirm, info, out, table } from '../prompt';
import { findOrg, findProject, openApi, openVault } from '../session';
import { readConfig, writeConfig } from '../store';

const projectOf = (program: Command) => program.opts<{ project?: string }>().project;

export function registerProjectCommands(program: Command): void {
  const project = program.command('project').description('projects');

  project
    .command('list')
    .alias('ls')
    .description('list projects in the selected organization')
    .option('-o, --org <name>', 'organization (default: the selected one)')
    .option('-a, --all', 'list projects in every organization')
    .action(async (opts: { org?: string; all?: boolean }) => {
      const { api } = await openApi();
      const orgId = opts.all ? undefined : (await findOrg(api, opts.org)).id;
      const { projects } = await api.projects.list(orgId);
      const current = readConfig().project?.id;
      out(
        table(
          projects.map((p) => [
            p.id === current ? '*' : '',
            p.orgName,
            p.name,
            p.role ?? 'org owner',
            p.access === 'org_owner' ? 'manage only' : p.status === 'active' ? '' : 'awaiting key',
            String(p.secretCount),
            String(p.memberCount),
          ]),
          ['', 'ORG', 'NAME', 'ROLE', 'STATE', 'SECRETS', 'MEMBERS'],
        ),
      );
    });

  project
    .command('create <name>')
    .description('create a project in the selected organization and select it')
    .option('-d, --description <text>')
    .option('-o, --org <name>', 'organization (default: the selected one)')
    .action(async (name: string, opts: { description?: string; org?: string }) => {
      const vault = await openVault(`create project "${name}"`);
      const org = await findOrg(vault.api, opts.org);
      const created = await vault.createProject(org.id, name, opts.description);
      writeConfig({
        ...readConfig(),
        org: { id: org.id, name: org.name },
        project: { id: created.id, name: created.name },
      });
      info(`Created "${created.name}" in ${org.name} and selected it.`);
    });

  project
    .command('use <name>')
    .description('select the project later commands act on')
    .action(async (name: string) => {
      const { api } = await openApi();
      const found = await findProject(api, name);
      writeConfig({
        ...readConfig(),
        org: { id: found.orgId, name: found.orgName },
        project: { id: found.id, name: found.name },
      });
      info(`Using "${found.name}" in ${found.orgName}.`);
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
      const vault = await openVault(`share a project with ${email}`);
      const found = await findProject(vault.api, projectOf(program));
      const result = await vault.api.members.share(found.id, {
        email,
        role: opts.role as AssignableRole,
      });
      if (result.outcome === 'shared') {
        // This client holds the key, so the handover happens right away. Only this grant is
        // confirmed here: agent shares elsewhere still wait for their own confirmation.
        const { fulfilled } = await vault.fulfilKeyRequests(
          async (request) => request.projectId === found.id && request.email === result.email,
        );
        const keyed = fulfilled.some(
          (request) => request.projectId === found.id && request.email === result.email,
        );
        info(
          keyed
            ? `Shared "${found.name}" with ${result.email} as ${result.role}.`
            : `Shared "${found.name}" with ${result.email} as ${result.role}. ` +
                'They can read it once a project owner hands over the key.',
        );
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
      const vault = await openVault(`remove ${email} and rotate the project key`);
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
    .description('recent activity in the project (org owners only)')
    .action(async () => {
      const { api } = await openApi();
      const found = await findProject(api, projectOf(program));
      // The audit log lives on the org and is visible to its owners.
      const { entries } = await api.orgs.audit(found.orgId, { projectId: found.id });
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
