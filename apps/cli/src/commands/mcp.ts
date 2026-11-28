import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
  checkSharePasscode,
  resolvePolicy,
  type ApiClient,
  type Project,
  type Vault,
} from '@crypwt/shared';
import type { Command } from 'commander';
import { z } from 'zod';
import { askHumanSecret } from '../human-prompt';
import { CliError, setIo, terminalIo, type Io } from '../prompt';
import { describeError, findOrg, openApi, openVault } from '../session';
import { listShareables, SHARE_EXPIRES, toSelection } from '../shareable';
import { VERSION } from '../program';

const INSTRUCTIONS = [
  'Local crypwt tools, running on the user’s machine with their account.',
  'They return names only: env variable names and secret labels. No tool returns a value, and none can add or change a secret.',
  'Listing keys and creating links show a Touch ID or password prompt that only the user can approve.',
  'Create a share link only when the user asked for one. The user sets its passcode in a dialog; never ask for it, guess it or mention a value.',
  'Give the link to the user and remind them to send the passcode separately.',
].join(' ');

export interface McpDeps {
  openApi: () => Promise<{ api: ApiClient }>;
  openVault: (reason: string) => Promise<Vault>;
  askHumanSecret: (title: string, message: string) => Promise<string>;
}

const defaultDeps: McpDeps = { openApi, openVault, askHumanSecret };

function json(value: unknown) {
  return { content: [{ type: 'text' as const, text: JSON.stringify(value, null, 2) }] };
}

/** Failures go to the model as short messages, never with values or stack traces. */
async function guarded<T>(run: () => Promise<T>) {
  try {
    return json(await run());
  } catch (error) {
    return { isError: true, content: [{ type: 'text' as const, text: describeError(error) }] };
  }
}

async function resolveProject(api: ApiClient, project: string, org?: string): Promise<Project> {
  const orgId = org ? (await findOrg(api, org)).id : undefined;
  const { projects } = await api.projects.list(orgId);
  const wanted = project.trim().toLowerCase();
  const matches = projects.filter(
    (p) => p.access === 'member' && (p.id === wanted || p.name.toLowerCase() === wanted),
  );
  if (matches.length === 1) return matches[0]!;
  if (matches.length > 1) throw new CliError(`several projects are named "${project}", pass org`);
  throw new CliError(`no project "${project}" that you are a member of`);
}

/**
 * The local MCP server: what an agent may do with secrets on this machine without ever
 * seeing one. Values are decrypted in this process to find key names and to seal links;
 * only names, counts and the link itself go back to the agent.
 */
export function buildLocalMcp(deps: McpDeps = defaultDeps): McpServer {
  const server = new McpServer(
    { name: 'crypwt-local', version: VERSION },
    { instructions: INSTRUCTIONS },
  );
  const orgArg = z.string().optional().describe('Organization (workspace) name or id');
  const projectArg = z.string().describe('Project name or id');

  server.registerTool(
    'list_orgs',
    {
      title: 'List workspaces',
      description: 'Organizations (workspaces) the user belongs to.',
      annotations: { readOnlyHint: true },
    },
    () =>
      guarded(async () => {
        const { api } = await deps.openApi();
        return (await api.orgs.list()).orgs.map((o) => ({
          name: o.name,
          role: o.role,
          personal: o.personal,
          projects: o.projectCount,
        }));
      }),
  );

  server.registerTool(
    'list_projects',
    {
      title: 'List projects',
      description: 'Projects the user can read, optionally in one organization.',
      inputSchema: { org: orgArg },
      annotations: { readOnlyHint: true },
    },
    ({ org }) =>
      guarded(async () => {
        const { api } = await deps.openApi();
        const orgId = org ? (await findOrg(api, org)).id : undefined;
        return (await api.projects.list(orgId)).projects
          .filter((p) => p.access === 'member')
          .map((p) => ({ org: p.orgName, name: p.name, role: p.role, secrets: p.secretCount }));
      }),
  );

  server.registerTool(
    'list_keys',
    {
      title: 'List key names',
      description:
        'Env variable names and secret labels in a project, without values. Asks the user ' +
        'to approve with Touch ID or their password, since key names are encrypted.',
      inputSchema: { project: projectArg, org: orgArg },
      annotations: { readOnlyHint: true },
    },
    ({ project, org }) =>
      guarded(async () => {
        const { api } = await deps.openApi();
        const target = await resolveProject(api, project, org);
        const vault = await deps.openVault(`agent: list key names in ${target.name}`);
        const items = await listShareables(vault, await vault.api.projects.get(target.id));
        return {
          project: target.name,
          org: target.orgName,
          keys: items.map((i) => ({
            name: i.name,
            kind: i.kind,
            ...(i.secret ? { in: i.secret } : {}),
          })),
        };
      }),
  );

  server.registerTool(
    'create_share_link',
    {
      title: 'Create a one-time share link',
      description:
        'Makes a passcode-protected link to the named keys (from list_keys). The user approves ' +
        'with Touch ID and types the passcode in a dialog; you get only the link. The link ' +
        'opens once and its page clears 5 minutes after opening.',
      inputSchema: {
        project: projectArg,
        keys: z.array(z.string()).min(1).max(50).describe('Names as list_keys returns them'),
        expires: z
          .enum(['1h', '24h', '7d'])
          .optional()
          .describe('How long the link lasts if nobody opens it (default 24h)'),
        org: orgArg,
      },
      annotations: { destructiveHint: false, openWorldHint: true },
    },
    ({ project, keys, expires, org }) =>
      guarded(async () => {
        const { api } = await deps.openApi();
        const target = await resolveProject(api, project, org);
        const { orgs } = await api.orgs.list();
        const policy = resolvePolicy(orgs.find((o) => o.id === target.orgId)?.policy);
        if (!policy.shareLinks) throw new CliError(`${target.orgName} does not allow share links`);
        if (policy.agentShares === 'off') {
          throw new CliError(`${target.orgName} does not allow agents to share`);
        }
        const vault = await deps.openVault(
          `agent: share ${keys.length} item${keys.length === 1 ? '' : 's'} from ${target.name}`,
        );
        const full = await vault.api.projects.get(target.id);
        const available = await listShareables(vault, full);
        const missing = keys.filter((k) => !available.some((a) => a.name === k));
        if (missing.length) throw new CliError(`not in ${target.name}: ${missing.join(', ')}`);
        const picked = available.filter((a) => keys.includes(a.name));
        const what = picked.map((p) => p.name).join(', ');
        const passcode = await deps.askHumanSecret(
          'crypwt share link',
          `An agent is creating a one-time link to ${what} from ${target.name}.\n\n` +
            'Set a passcode for it (at least 6 characters), or Cancel to refuse.',
        );
        checkSharePasscode(passcode);
        const again = await deps.askHumanSecret('crypwt share link', 'Type the passcode again.');
        if (again !== passcode) throw new CliError('the passcodes did not match');
        const created = await vault.shareBundle(
          full,
          toSelection(picked),
          passcode,
          SHARE_EXPIRES[expires ?? '24h']!,
        );
        return {
          url: created.link,
          items: created.items,
          expiresAt: created.expiresAt,
          note: 'Opens once with the passcode the user set; send the passcode separately.',
        };
      }),
  );

  return server;
}

/** Stdout carries the MCP protocol, so nothing else may be written there. */
const quietIo: Io = {
  ...terminalIo,
  interactive: () => false,
  out: (text) => void process.stderr.write(`${text}\n`),
  value: () => {},
  progress: () => {},
};

export function registerMcpCommand(program: Command): void {
  program
    .command('mcp')
    .description(
      'run the local MCP server for agents (stdio): key names and share links, no values',
    )
    .action(async () => {
      setIo(quietIo);
      const server = buildLocalMcp();
      await server.connect(new StdioServerTransport());
      // Runs until the agent closes stdin.
      await new Promise<void>((resolve) => process.stdin.on('close', resolve));
    });
}
