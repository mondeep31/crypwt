import {
  AGENT_SHARE_MODES,
  domainSchema,
  ORG_ROLES,
  orgTemplatesRequest,
  TEMPLATE_PREFIX,
  type AgentShareMode,
  type OrgPolicy,
  type OrgPolicyPatch,
  type OrgRole,
  type OrgTemplate,
} from '@crypwt/shared';
import type { Command } from 'commander';
import { readFileSync } from 'node:fs';
import { CliError, confirm, info, out, table } from '../prompt';
import { findOrg, openApi, openVault } from '../session';
import { readConfig, writeConfig } from '../store';

const orgOf = (command: Command) => command.parent?.opts<{ org?: string }>().org;
/** `crypwt org -o <name> template ...`: the org option sits two levels up. */
const orgOfNested = (command: Command) => command.parent?.parent?.opts<{ org?: string }>().org;

function describeFields(template: OrgTemplate): string {
  return template.fields.map((f) => (f.required ? `${f.key}*` : f.key)).join(', ');
}

/** Reads `{ "templates": [...] }` (or a bare array) and checks it like the server does. */
function readTemplatesFile(path: string): OrgTemplate[] {
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'));
  } catch (error) {
    throw new CliError(`cannot read ${path}: ${(error as Error).message}`);
  }
  const parsed = orgTemplatesRequest.safeParse(Array.isArray(raw) ? { templates: raw } : raw);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    throw new CliError(`${path}: ${issue?.path.join('.') || 'templates'}: ${issue?.message}`);
  }
  return parsed.data.templates;
}

function parseOrgRole(role: string): OrgRole {
  if (!(ORG_ROLES as readonly string[]).includes(role)) {
    throw new CliError(`role must be one of: ${ORG_ROLES.join(', ')}`);
  }
  return role as OrgRole;
}

function parseOnOff(flag: string, value: string): boolean {
  if (value === 'on') return true;
  if (value === 'off') return false;
  throw new CliError(`${flag} must be on or off`);
}

interface PolicyOptions {
  require2fa?: string;
  domains?: string;
  shareLinks?: string;
  agentShares?: string;
  breachCheck?: string;
}

function policyPatch(opts: PolicyOptions): OrgPolicyPatch {
  const patch: OrgPolicyPatch = {};
  if (opts.require2fa !== undefined)
    patch.require2fa = parseOnOff('--require-2fa', opts.require2fa);
  if (opts.shareLinks !== undefined)
    patch.shareLinks = parseOnOff('--share-links', opts.shareLinks);
  if (opts.breachCheck !== undefined) {
    patch.breachCheck = parseOnOff('--breach-check', opts.breachCheck);
  }
  if (opts.agentShares !== undefined) {
    if (!(AGENT_SHARE_MODES as readonly string[]).includes(opts.agentShares)) {
      throw new CliError(`--agent-shares must be one of: ${AGENT_SHARE_MODES.join(', ')}`);
    }
    patch.agentShares = opts.agentShares as AgentShareMode;
  }
  if (opts.domains !== undefined) {
    const raw = opts.domains.trim();
    patch.allowedEmailDomains =
      raw === 'none' || raw === ''
        ? []
        : raw.split(',').map((domain) => {
            const parsed = domainSchema.safeParse(domain);
            if (!parsed.success) throw new CliError(`not a domain name: ${domain.trim()}`);
            return parsed.data;
          });
  }
  return patch;
}

function printPolicy(policy: OrgPolicy): void {
  const onOff = (value: boolean) => (value ? 'on' : 'off');
  out(
    table([
      ['require two-factor', onOff(policy.require2fa)],
      [
        'allowed email domains',
        policy.allowedEmailDomains.length > 0 ? policy.allowedEmailDomains.join(', ') : 'any',
      ],
      ['one-time share links', onOff(policy.shareLinks)],
      ['agent shares', policy.agentShares],
      ['breach check', onOff(policy.breachCheck)],
    ]),
  );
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
            o.personal ? `${o.name} (personal)` : o.name,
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
    .command('policy')
    .description('show or change the security policy (changes: owners only)')
    .option('--require-2fa <on|off>', 'members need a two-factor code or a passkey')
    .option('--domains <list>', 'comma-separated domains new members may come from, or none')
    .option('--share-links <on|off>', 'allow one-time share links')
    .option('--agent-shares <mode>', AGENT_SHARE_MODES.join(' | '))
    .option('--breach-check <on|off>', 'let clients check passwords against known breaches')
    .action(async (opts: PolicyOptions, command: Command) => {
      const patch = policyPatch(opts);
      const { api } = await openApi();
      const found = await findOrg(api, orgOf(command));
      if (Object.keys(patch).length === 0) {
        printPolicy((await api.orgs.get(found.id)).policy);
        return;
      }
      const updated = await api.orgs.update(found.id, { policy: patch });
      info(`Updated the policy of "${found.name}".`);
      printPolicy(updated.policy);
    });

  org
    .command('templates')
    .description('secret templates of the organization')
    .action(async (_opts: unknown, command: Command) => {
      const { api } = await openApi();
      const found = await findOrg(api, orgOf(command));
      const { templates } = await api.orgs.templates(found.id);
      if (templates.length === 0) {
        info(`"${found.name}" has no templates. Owners add them with: crypwt org template set`);
        return;
      }
      out(
        table(
          templates.map((t) => [`${TEMPLATE_PREFIX}${t.id}`, t.name, describeFields(t)]),
          ['TYPE', 'NAME', 'FIELDS (* required)'],
        ),
      );
    });

  const template = org.command('template').description('one secret template');

  template
    .command('show <id>')
    .description('print a template as JSON')
    .action(async (id: string, _opts: unknown, command: Command) => {
      const { api } = await openApi();
      const found = await findOrg(api, orgOfNested(command));
      const { templates } = await api.orgs.templates(found.id);
      const wanted = id.startsWith(TEMPLATE_PREFIX) ? id.slice(TEMPLATE_PREFIX.length) : id;
      const match = templates.find((t) => t.id === wanted);
      if (!match) throw new CliError(`"${found.name}" has no template "${wanted}"`);
      out(JSON.stringify(match, null, 2));
    });

  template
    .command('set <file>')
    .description('replace all templates from a JSON file {"templates": [...]} (owners only)')
    .action(async (file: string, _opts: unknown, command: Command) => {
      const templates = readTemplatesFile(file);
      const { api } = await openApi();
      const found = await findOrg(api, orgOfNested(command));
      await api.orgs.setTemplates(found.id, templates);
      info(`Saved ${templates.length} template(s) to "${found.name}".`);
    });

  org
    .command('members')
    .description('who belongs to the organization (owners only)')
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
    .description('recent activity in the organization (members see only their own)')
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
      const vault = await openVault(`remove ${email} and rotate project keys`);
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
