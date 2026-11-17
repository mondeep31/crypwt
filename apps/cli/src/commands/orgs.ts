import { ORG_ROLES, type OrgRole } from '@crypwt/shared';
import type { Command } from 'commander';
import { CliError, confirm, info, out, table } from '../prompt';
import { findOrg, openApi, openVault } from '../session';
import { readConfig, writeConfig } from '../store';

const orgOf = (command: Command) => command.parent?.opts<{ org?: string }>().org;

function parseOrgRole(role: string): OrgRole {
  if (!(ORG_ROLES as readonly string[]).includes(role)) {
    throw new CliError(`role must be one of: ${ORG_ROLES.join(', ')}`);
  }
  return role as OrgRole;
}

export function registerOrgCommands(program: Command): void {
  const org = program
    .command('org')
    .description('organizations')
    .option('-o, --org <name>', 'organization (default: the selected one)');

  org
    .command('list')
    .alias('ls')
    .description('organizations you belong to')
    .action(async () => {
      const { api } = await openApi();
      const { orgs } = await api.orgs.list();
      const current = readConfig().org?.id;
      out(
        table(
          orgs.map((o) => [
            o.id === current ? '*' : '',
            o.name,
            o.role,
            String(o.projectCount),
            String(o.memberCount),
          ]),
          ['', 'NAME', 'ROLE', 'PROJECTS', 'MEMBERS'],
        ),
      );
    });

  org
    .command('create <name>')
    .description('create an organization and select it')
    .action(async (name: string) => {
      const { api } = await openApi();
      const created = await api.orgs.create({ name });
      writeConfig({
        ...readConfig(),
        org: { id: created.id, name: created.name },
        project: undefined,
      });
      info(`Created and selected "${created.name}".`);
    });

  org
    .command('use <name>')
    .description('select the organization later commands act on')
    .action(async (name: string) => {
      const { api } = await openApi();
      const found = await findOrg(api, name);
      const config = readConfig();
      writeConfig({
        ...config,
        org: { id: found.id, name: found.name },
        // A selected project from another org would be surprising; drop it.
        project: config.org?.id === found.id ? config.project : undefined,
      });
      info(`Using "${found.name}".`);
    });

  org
    .command('rename <name>')
    .description('rename the organization (owners only)')
    .action(async (name: string, _opts: unknown, command: Command) => {
      const { api } = await openApi();
      const found = await findOrg(api, orgOf(command));
      const updated = await api.orgs.update(found.id, { name });
      const config = readConfig();
      if (config.org?.id === found.id) {
        writeConfig({ ...config, org: { id: updated.id, name: updated.name } });
      }
      info(`Renamed "${found.name}" to "${updated.name}".`);
    });

  org
    .command('delete <name>')
    .description('delete an empty organization (owners only)')
    .option('-y, --yes', 'do not ask')
    .action(async (name: string, opts: { yes?: boolean }) => {
      const { api } = await openApi();
      const found = await findOrg(api, name);
      if (!opts.yes && !(await confirm(`Delete the organization "${found.name}"?`))) {
        throw new CliError('not deleted');
      }
      await api.orgs.remove(found.id);
      const config = readConfig();
      if (config.org?.id === found.id)
        writeConfig({ ...config, org: undefined, project: undefined });
      info(`Deleted "${found.name}".`);
    });

  org
    .command('members')
    .description('who belongs to the organization')
    .action(async (_opts: unknown, command: Command) => {
      const { api } = await openApi();
      const found = await findOrg(api, orgOf(command));
      const { members, invites } = await api.orgs.members(found.id);
      out(
        table(
          [
            ...members.map((m) => [m.email, m.role, 'member', String(m.projectCount)]),
            ...invites.map((i) => [i.email, i.role, 'invited', '']),
          ],
          ['EMAIL', 'ROLE', 'STATE', 'PROJECTS'],
        ),
      );
    });

  org
    .command('audit')
    .description('recent activity across the organization (owners only)')
    .option('-u, --user <email>', 'only events by this person')
    .action(async (opts: { user?: string }, command: Command) => {
      const { api } = await openApi();
      const found = await findOrg(api, command.parent?.opts<{ org?: string }>().org);
      let actorId: string | undefined;
      if (opts.user) {
        const address = opts.user.trim().toLowerCase();
        const { actors } = await api.orgs.auditFilters(found.id);
        const match = actors.find((a) => a.email === address);
        if (!match) throw new CliError(`no activity by ${address} in "${found.name}"`);
        actorId = match.id;
      }
      const { entries } = await api.orgs.audit(found.id, { actorId });
      out(
        table(
          entries.map((e) => [
            e.createdAt.replace('T', ' ').slice(0, 19),
            e.actorEmail ?? '-',
            e.via,
            e.action,
            e.projectName ?? '',
            e.target ?? '',
          ]),
          ['TIME (UTC)', 'ACTOR', 'VIA', 'ACTION', 'PROJECT', 'TARGET'],
        ),
      );
    });

  org
    .command('add <email>')
    .description('add someone to the organization (owners only)')
    .option('-r, --role <role>', ORG_ROLES.join(' | '), 'member')
    .action(async (email: string, opts: { role: string }, command: Command) => {
      const role = parseOrgRole(opts.role);
      const { api } = await openApi();
      const found = await findOrg(api, orgOf(command));
      const result = await api.orgs.addMember(found.id, { email, role });
      if (result.outcome === 'added') {
        info(`Added ${result.email} to "${found.name}" as ${result.role}.`);
      } else if (result.emailed) {
        info(`${result.email} has no account yet. An invite was emailed.`);
      } else {
        info(`${result.email} has no account yet. Send them this link:`);
        out(result.inviteUrl!);
      }
    });

  org
    .command('role <email> <role>')
    .description(`change someone's org role (${ORG_ROLES.join(' | ')})`)
    .action(async (email: string, roleName: string, _opts: unknown, command: Command) => {
      const role = parseOrgRole(roleName);
      const { api } = await openApi();
      const found = await findOrg(api, orgOf(command));
      const { members } = await api.orgs.members(found.id);
      const member = members.find((m) => m.email === email.trim().toLowerCase());
      if (!member) throw new CliError(`${email} is not in "${found.name}"`);
      await api.orgs.setMemberRole(found.id, member.userId, role);
      info(`${member.email} is now ${role} of "${found.name}".`);
    });

  org
    .command('remove <email>')
    .description('remove someone from the organization and all of its projects')
    .action(async (email: string, _opts: unknown, command: Command) => {
      const vault = await openVault();
      const found = await findOrg(vault.api, orgOf(command));
      const { members, invites } = await vault.api.orgs.members(found.id);
      const address = email.trim().toLowerCase();
      const member = members.find((m) => m.email === address);
      const invite = invites.find((i) => i.email === address);
      if (member) {
        await vault.api.orgs.removeMember(found.id, member.userId);
        const { rotated } = await vault.maintain();
        info(`Removed ${address} from "${found.name}".`);
        if (rotated.length > 0) {
          info(
            `Replaced the key of ${rotated.length} project(s). Change any secret they have seen.`,
          );
        }
      } else if (invite) {
        await vault.api.orgs.revokeInvite(found.id, invite.id);
        info(`Cancelled the invite for ${address}.`);
      } else {
        throw new CliError(`${address} is not in "${found.name}"`);
      }
    });
}
