import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { WebStandardStreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js';
import { ASSIGNABLE_ROLES, emailSchema, type Project } from '@crypwt/shared';
import { and, eq, gt, isNull, or } from 'drizzle-orm';
import { Hono } from 'hono';
import { z } from 'zod';
import type { Actor, AppEnv, Deps, UserRow } from '../context';
import { schema } from '../db';
import { forbidden, HttpError, notFound, unauthorized } from '../lib/http';
import { hashToken, isTokenOfKind } from '../lib/secrets';
import { accountDisabled, bearerToken } from '../lib/sessions';
import { listSecretMeta } from '../routes/secrets';
import { listProjects } from '../services/access';
import { listOrgs } from '../services/orgs';
import {
  listKeyRequests,
  listMembers,
  removeMember,
  revokeInvite,
  shareProject,
} from '../services/sharing';

const INSTRUCTIONS = [
  'crypwt is a secrets vault organised into organizations, each holding projects.',
  'Org owners manage every project in their org but can only read secrets of projects they are a member of.',
  "These tools expose names and labels only. Secret values are encrypted on the user's devices and are not available here.",
  'Sharing records the grant immediately; the recipient can open the secrets once the CLI or dashboard of a project owner has next been used.',
  'Only share or revoke access when the user has asked for it explicitly, and repeat the email address and role back to them.',
].join(' ');

function json(value: unknown) {
  return { content: [{ type: 'text' as const, text: JSON.stringify(value, null, 2) }] };
}

/** Tool failures are reported to the model as results, never as stack traces. */
async function guarded<T>(run: () => Promise<T>) {
  try {
    return json(await run());
  } catch (error) {
    const message = error instanceof HttpError ? error.message : 'internal error';
    if (!(error instanceof HttpError)) console.error('mcp tool failed:', error);
    return { isError: true, content: [{ type: 'text' as const, text: message }] };
  }
}

/**
 * Builds the tool set for one authenticated user.
 * Nothing registered here reads `secret_versions`, so no ciphertext can leave through MCP.
 */
export function buildMcpServer(deps: Deps, actor: Actor): McpServer {
  const { db } = deps;
  const server = new McpServer(
    { name: 'crypwt', version: '0.1.0' },
    { instructions: INSTRUCTIONS },
  );

  async function resolveOrgId(reference: string | undefined): Promise<string | undefined> {
    if (!reference) return undefined;
    const wanted = reference.trim().toLowerCase();
    const matches = (await listOrgs(db, actor.user.id)).filter(
      (o) => o.id === wanted || o.name.toLowerCase() === wanted,
    );
    if (matches.length === 1) return matches[0]!.id;
    if (matches.length > 1) {
      throw new HttpError(
        409,
        'ambiguous',
        `several organizations are named "${reference}", use the id`,
      );
    }
    throw notFound(`no organization "${reference}" that you belong to`);
  }

  async function resolveProject(reference: string, org?: string): Promise<Project> {
    const projects = await listProjects(db, actor.user.id, { orgId: await resolveOrgId(org) });
    const wanted = reference.trim().toLowerCase();
    const matches = projects.filter((p) => p.id === wanted || p.name.toLowerCase() === wanted);
    if (matches.length === 1) return matches[0]!;
    if (matches.length > 1) {
      throw new HttpError(
        409,
        'ambiguous',
        `several projects are named "${reference}", pass the org or use the project id`,
      );
    }
    throw notFound(`no project "${reference}" that you can access`);
  }

  const projectArg = z.string().min(1).max(120).describe('Project name or id');
  const orgArg = z
    .string()
    .min(1)
    .max(120)
    .optional()
    .describe('Organization name or id, to narrow the lookup');

  server.registerTool(
    'list_orgs',
    {
      title: 'List organizations',
      description: 'Organizations the user belongs to, with their role (owner or member) in each.',
      annotations: { readOnlyHint: true },
    },
    () =>
      guarded(async () =>
        (await listOrgs(db, actor.user.id)).map((o) => ({
          id: o.id,
          name: o.name,
          role: o.role,
          projects: o.projectCount,
          members: o.memberCount,
        })),
      ),
  );

  server.registerTool(
    'list_projects',
    {
      title: 'List projects',
      description:
        'Projects the user can access, with their role in each. Projects listed with ' +
        'access "org_owner" are managed by the user as org owner but cannot be read by them.',
      inputSchema: { org: orgArg },
      annotations: { readOnlyHint: true },
    },
    ({ org }) =>
      guarded(async () =>
        (await listProjects(db, actor.user.id, { orgId: await resolveOrgId(org) })).map((p) => ({
          id: p.id,
          org: p.orgName,
          name: p.name,
          description: p.description,
          access: p.access,
          role: p.role,
          accessStatus: p.status,
          secrets: p.secretCount,
          members: p.memberCount,
        })),
      ),
  );

  server.registerTool(
    'list_secrets',
    {
      title: 'List secret labels',
      description: 'Labels and types of the secrets in a project. Values are never returned.',
      inputSchema: { project: projectArg, org: orgArg },
      annotations: { readOnlyHint: true },
    },
    ({ project, org }) =>
      guarded(async () => {
        const target = await resolveProject(project, org);
        if (target.access !== 'member') {
          throw forbidden('you manage this project as org owner but are not a member of it');
        }
        const secrets = await listSecretMeta(db, target.id);
        return {
          project: target.name,
          secrets: secrets.map((s) => ({
            label: s.label,
            type: s.type,
            version: s.version,
            updatedAt: s.updatedAt,
          })),
        };
      }),
  );

  server.registerTool(
    'list_members',
    {
      title: 'List project members',
      description:
        'Who has access to a project, their roles, and invites that have not been accepted.',
      inputSchema: { project: projectArg, org: orgArg },
      annotations: { readOnlyHint: true },
    },
    ({ project, org }) =>
      guarded(async () => {
        const target = await resolveProject(project, org);
        const { members, invites } = await listMembers(db, actor, target.id);
        return {
          project: target.name,
          members: members.map((m) => ({ email: m.email, role: m.role, accessStatus: m.status })),
          pendingInvites: invites.map((i) => ({ email: i.email, role: i.role })),
        };
      }),
  );

  server.registerTool(
    'share_project',
    {
      title: 'Share a project',
      description:
        'Give an email address access to a project. Requires being a project owner or an owner of its organization. ' +
        'If the address has no account yet, an invite is created.',
      inputSchema: {
        project: projectArg,
        org: orgArg,
        email: emailSchema.describe('Email address of the person to share with'),
        role: z
          .enum(ASSIGNABLE_ROLES)
          .default('viewer')
          .describe('viewer reads, editor writes, owner also manages members'),
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false },
    },
    ({ project, org, email, role }) =>
      guarded(async () => {
        const target = await resolveProject(project, org);
        const result = await shareProject(deps, actor, target.id, email, role);
        return {
          project: target.name,
          ...result,
          next:
            result.outcome === 'shared'
              ? 'Access is recorded. The key is handed over the next time a project owner uses the CLI or dashboard.'
              : result.emailed
                ? 'An invite was emailed. Access starts after they register.'
                : 'No account exists for this address. Send them the invite link to register.',
        };
      }),
  );

  server.registerTool(
    'revoke_access',
    {
      title: 'Revoke project access',
      description: 'Remove a member from a project, or cancel a pending invite, by email address.',
      inputSchema: { project: projectArg, org: orgArg, email: emailSchema },
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true },
    },
    ({ project, org, email }) =>
      guarded(async () => {
        const target = await resolveProject(project, org);
        const { members, invites } = await listMembers(db, actor, target.id);
        const member = members.find((m) => m.email === email);
        if (member) {
          const { rotationNeeded } = await removeMember(deps, actor, target.id, member.userId);
          return {
            project: target.name,
            revoked: email,
            note: rotationNeeded
              ? 'Access is removed. The project key is replaced the next time a project owner uses the CLI or dashboard; rotate any secret this person has seen.'
              : 'Access is removed. They never received the project key.',
          };
        }
        const invite = invites.find((i) => i.email === email);
        if (invite) {
          await revokeInvite(deps, actor, target.id, invite.id);
          return {
            project: target.name,
            revoked: email,
            note: 'The pending invite was cancelled.',
          };
        }
        throw notFound(`${email} has no access to "${target.name}"`);
      }),
  );

  server.registerTool(
    'list_pending_shares',
    {
      title: 'List pending shares',
      description:
        'Grants that are recorded but still waiting for a key handover from a project owner client.',
      annotations: { readOnlyHint: true },
    },
    () =>
      guarded(async () =>
        (await listKeyRequests(db, actor.user.id)).map((r) => ({
          project: r.projectName,
          email: r.email,
          role: r.role,
          grantedVia: r.grantedVia,
          grantedBy: r.grantedByEmail,
          since: r.createdAt,
        })),
      ),
  );

  return server;
}

export function mcpRoutes(deps: Deps) {
  const { db, limiter } = deps;
  const app = new Hono<AppEnv>();

  app.all('/', async (c) => {
    if (c.req.method !== 'POST') {
      // Stateless server: there is no session stream to open or close.
      return c.json(
        { jsonrpc: '2.0', error: { code: -32000, message: 'method not allowed' }, id: null },
        405,
      );
    }
    // A browser never needs this endpoint; refusing Origin blocks cross-site and DNS-rebinding use.
    if (c.req.header('origin'))
      throw new HttpError(403, 'forbidden', 'browser requests are not accepted');

    const token = bearerToken(c);
    if (!token || !isTokenOfKind(token, 'api')) {
      c.header('www-authenticate', 'Bearer realm="crypwt"');
      throw unauthorized('an API token is required');
    }
    limiter.hit(`mcp:${c.get('ip')}`, 120, 60_000);

    const now = new Date();
    const [row] = await db
      .select({ token: schema.apiTokens, user: schema.users })
      .from(schema.apiTokens)
      .innerJoin(schema.users, eq(schema.users.id, schema.apiTokens.userId))
      .where(
        and(
          eq(schema.apiTokens.tokenHash, hashToken(token)),
          or(isNull(schema.apiTokens.expiresAt), gt(schema.apiTokens.expiresAt, now)),
        ),
      )
      .limit(1);
    if (!row || !row.token.scopes.includes('mcp')) {
      c.header('www-authenticate', 'Bearer realm="crypwt", error="invalid_token"');
      throw unauthorized('API token is invalid or expired', 'invalid_token');
    }
    if (row.user.disabledAt) throw accountDisabled();
    await db
      .update(schema.apiTokens)
      .set({ lastUsedAt: now })
      .where(eq(schema.apiTokens.id, row.token.id));

    const actor: Actor = { user: row.user as UserRow, via: 'mcp', ip: c.get('ip') };
    const server = buildMcpServer(deps, actor);
    const transport = new WebStandardStreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableJsonResponse: true,
    });
    await server.connect(transport);
    try {
      return await transport.handleRequest(c.req.raw);
    } finally {
      void server.close();
    }
  });

  return app;
}
