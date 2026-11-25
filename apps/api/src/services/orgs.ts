import { resolvePolicy } from '@crypwt/shared';
import type {
  OrgPolicyPatch,
  AuditFilters,
  AuditPage,
  AuditQuery,
  Org,
  OrgMember,
  OrgMembersResponse,
  OrgRole,
  OrgShareResponse,
  OrgTemplate,
} from '@crypwt/shared';
import { and, count, desc, eq, inArray, isNotNull, isNull, sql, type SQL } from 'drizzle-orm';
import type { Actor, Deps } from '../context';
import type { Db, Tx } from '../db';
import { schema } from '../db';
import { audit } from '../lib/audit';
import { badRequest, conflict, forbidden, notFound } from '../lib/http';
import { newToken } from '../lib/secrets';
import { lockOrg, requireEmailAllowed, requireOrgRole } from './access';
import { INVITE_TTL_MS, inviteUrl } from './sharing';
import { dropSharesOf } from './shares';

const orgColumns = {
  org: schema.organizations,
  role: schema.orgMembers.role,
  projectCount: sql<number>`(select count(*)::int from ${schema.projects} where ${schema.projects.orgId} = ${schema.organizations.id})`,
  memberCount: sql<number>`(select count(*)::int from ${schema.orgMembers} om where om.org_id = ${schema.organizations.id})`,
  ownerCount: sql<number>`(select count(*)::int from ${schema.orgMembers} om where om.org_id = ${schema.organizations.id} and om.role = 'owner')`,
};

function toOrg(row: {
  org: typeof schema.organizations.$inferSelect;
  role: OrgRole;
  projectCount: number;
  memberCount: number;
  ownerCount: number;
}): Org {
  return {
    id: row.org.id,
    name: row.org.name,
    role: row.role,
    projectCount: row.projectCount,
    memberCount: row.memberCount,
    ownerCount: row.ownerCount,
    personal: row.org.personal,
    policy: resolvePolicy(row.org.policy),
    createdAt: row.org.createdAt.toISOString(),
  };
}

export async function listOrgs(db: Db | Tx, userId: string, orgId?: string): Promise<Org[]> {
  const rows = await db
    .select(orgColumns)
    .from(schema.orgMembers)
    .innerJoin(schema.organizations, eq(schema.organizations.id, schema.orgMembers.orgId))
    .where(
      orgId
        ? and(eq(schema.orgMembers.userId, userId), eq(schema.orgMembers.orgId, orgId))
        : eq(schema.orgMembers.userId, userId),
    )
    // The personal vault comes first, then everything else by name.
    .orderBy(desc(schema.organizations.personal), schema.organizations.name);
  return rows.map(toOrg);
}

export const PERSONAL_ORG_NAME = 'Personal';

/** Refuses an action that would share, rename or delete a personal vault. */
export function refusePersonal(org: { personal: boolean }, what = 'shared'): void {
  if (org.personal) throw forbidden(`a personal vault cannot be ${what}`, 'personal_vault');
}

/**
 * Makes sure the user has a personal vault org, for accounts created before it existed.
 * Idempotent and safe under concurrent calls (the unique index on personal orgs decides).
 * The project inside it is created by a client, which holds the keys.
 */
export async function ensurePersonalOrg(db: Db | Tx, userId: string): Promise<void> {
  const find = async () => {
    const [row] = await db
      .select({ id: schema.organizations.id })
      .from(schema.organizations)
      .where(
        and(eq(schema.organizations.createdBy, userId), eq(schema.organizations.personal, true)),
      )
      .limit(1);
    return row?.id;
  };
  let orgId = await find();
  if (!orgId) {
    await db
      .insert(schema.organizations)
      .values({ name: PERSONAL_ORG_NAME, personal: true, createdBy: userId })
      .onConflictDoNothing();
    orgId = await find();
    if (!orgId) return;
  }
  await db.insert(schema.orgMembers).values({ orgId, userId, role: 'owner' }).onConflictDoNothing();
}

export async function getOrg(db: Db | Tx, userId: string, orgId: string): Promise<Org> {
  const [org] = await listOrgs(db, userId, orgId);
  if (!org) throw notFound('organization not found');
  return org;
}

export async function createOrg(deps: Deps, actor: Actor, name: string): Promise<Org> {
  const orgId = await deps.db.transaction(async (tx) => {
    const [org] = await tx
      .insert(schema.organizations)
      .values({ name, createdBy: actor.user.id })
      .returning({ id: schema.organizations.id });
    await tx
      .insert(schema.orgMembers)
      .values({ orgId: org!.id, userId: actor.user.id, role: 'owner' });
    await audit(tx, actor, { action: 'org.create', orgId: org!.id, target: name });
    return org!.id;
  });
  return getOrg(deps.db, actor.user.id, orgId);
}

export async function renameOrg(deps: Deps, actor: Actor, orgId: string, name: string) {
  const { org } = await requireOrgRole(deps.db, orgId, actor.user.id, 'owner');
  refusePersonal(org, 'renamed');
  await deps.db
    .update(schema.organizations)
    .set({ name })
    .where(eq(schema.organizations.id, orgId));
  await audit(deps.db, actor, { action: 'org.update', orgId, target: name });
  return getOrg(deps.db, actor.user.id, orgId);
}

/**
 * Secret templates: names and field names only, which the server sees anyway as type ids.
 * Every org member reads them (project members are always org members); owners replace them.
 */
export async function getOrgTemplates(
  db: Db | Tx,
  actor: Actor,
  orgId: string,
): Promise<OrgTemplate[]> {
  const { org } = await requireOrgRole(db, orgId, actor.user.id, 'member');
  return org.templates;
}

export async function setOrgTemplates(
  deps: Deps,
  actor: Actor,
  orgId: string,
  templates: OrgTemplate[],
): Promise<OrgTemplate[]> {
  return deps.db.transaction(async (tx) => {
    await requireOrgRole(tx, orgId, actor.user.id, 'owner');
    await lockOrg(tx, orgId);
    await tx
      .update(schema.organizations)
      .set({ templates })
      .where(eq(schema.organizations.id, orgId));
    await audit(tx, actor, {
      action: 'org.templates',
      orgId,
      target: `${templates.length} ${templates.length === 1 ? 'template' : 'templates'}`,
    });
    return templates;
  });
}

/** A short, readable account of a policy change for the audit log. */
export function describePolicyPatch(patch: OrgPolicyPatch): string {
  const onOff = (value: boolean) => (value ? 'on' : 'off');
  const parts: string[] = [];
  if (patch.require2fa !== undefined) parts.push(`require2fa=${onOff(patch.require2fa)}`);
  if (patch.allowedEmailDomains !== undefined) {
    parts.push(`domains=${patch.allowedEmailDomains.join(',') || 'any'}`);
  }
  if (patch.shareLinks !== undefined) parts.push(`shareLinks=${onOff(patch.shareLinks)}`);
  if (patch.agentShares !== undefined) parts.push(`agentShares=${patch.agentShares}`);
  if (patch.breachCheck !== undefined) parts.push(`breachCheck=${onOff(patch.breachCheck)}`);
  return parts.join(', ');
}

/**
 * Merges a policy patch into the org's stored policy. Owners only, but deliberately
 * exempt from the two-factor requirement, so a lone owner can always turn it off again.
 */
export async function updateOrgPolicy(
  deps: Deps,
  actor: Actor,
  orgId: string,
  patch: OrgPolicyPatch,
): Promise<Org> {
  await deps.db.transaction(async (tx) => {
    await requireOrgRole(tx, orgId, actor.user.id, 'owner', { skipTwoFactor: true });
    const org = await lockOrg(tx, orgId);
    const policy: OrgPolicyPatch = { ...org.policy, ...patch };
    if (patch.allowedEmailDomains) {
      policy.allowedEmailDomains = [...new Set(patch.allowedEmailDomains)];
    }
    await tx.update(schema.organizations).set({ policy }).where(eq(schema.organizations.id, orgId));
    const target = describePolicyPatch(patch);
    if (target) await audit(tx, actor, { action: 'org.policy', orgId, target });
  });
  return getOrg(deps.db, actor.user.id, orgId);
}

export async function deleteOrg(deps: Deps, actor: Actor, orgId: string): Promise<void> {
  await deps.db.transaction(async (tx) => {
    const { org } = await requireOrgRole(tx, orgId, actor.user.id, 'owner');
    refusePersonal(org, 'deleted');
    await lockOrg(tx, orgId);
    const [projects] = await tx
      .select({ n: count() })
      .from(schema.projects)
      .where(eq(schema.projects.orgId, orgId));
    if ((projects?.n ?? 0) > 0) {
      throw conflict('delete or move every project in this organization first', 'org_not_empty');
    }
    await tx.delete(schema.organizations).where(eq(schema.organizations.id, orgId));
    // The org row is gone, so this entry is recorded without an org reference.
    await audit(tx, actor, { action: 'org.delete', target: org.name });
  });
}

export async function listOrgMembers(
  db: Db | Tx,
  actor: Actor,
  orgId: string,
): Promise<OrgMembersResponse> {
  // Members are not shown who else belongs to the org; only owners manage people.
  await requireOrgRole(db, orgId, actor.user.id, 'owner');
  const rows = await db
    .select({
      member: schema.orgMembers,
      email: schema.users.email,
      projectCount: sql<number>`(select count(*)::int from ${schema.projectMembers} pm join ${schema.projects} p on p.id = pm.project_id where p.org_id = ${schema.orgMembers.orgId} and pm.user_id = ${schema.orgMembers.userId})`,
    })
    .from(schema.orgMembers)
    .innerJoin(schema.users, eq(schema.users.id, schema.orgMembers.userId))
    .where(eq(schema.orgMembers.orgId, orgId))
    .orderBy(schema.orgMembers.createdAt);
  const invites = await db
    .select()
    .from(schema.invites)
    .where(and(eq(schema.invites.orgId, orgId), sql`${schema.invites.projectId} is null`))
    .orderBy(schema.invites.createdAt);

  const members: OrgMember[] = rows.map(({ member, email, projectCount }) => ({
    userId: member.userId,
    email,
    role: member.role,
    projectCount,
    createdAt: member.createdAt.toISOString(),
  }));
  return {
    members,
    invites: invites.map((invite) => ({
      id: invite.id,
      email: invite.email,
      role: invite.orgRole ?? 'member',
      createdAt: invite.createdAt.toISOString(),
      expiresAt: invite.expiresAt.toISOString(),
    })),
  };
}

/** Adds a registered user to the org, or invites an address that has no account yet. */
export async function addOrgMember(
  deps: Deps,
  actor: Actor,
  orgId: string,
  email: string,
  role: OrgRole,
): Promise<OrgShareResponse> {
  const { db } = deps;
  const { org } = await requireOrgRole(db, orgId, actor.user.id, 'owner');
  refusePersonal(org);
  if (email === actor.user.email) throw badRequest('you are already in this organization');
  requireEmailAllowed(org, email);

  const [recipient] = await db
    .select({ id: schema.users.id })
    .from(schema.users)
    .where(eq(schema.users.email, email))
    .limit(1);

  if (recipient) {
    await db.transaction(async (tx) => {
      const inserted = await tx
        .insert(schema.orgMembers)
        .values({ orgId, userId: recipient.id, role })
        .onConflictDoNothing()
        .returning({ userId: schema.orgMembers.userId });
      if (inserted.length === 0) {
        throw conflict(`${email} is already in this organization`, 'already_member');
      }
      // An org invite left from before they registered is now moot.
      await tx
        .delete(schema.invites)
        .where(
          and(
            eq(schema.invites.orgId, orgId),
            eq(schema.invites.email, email),
            sql`${schema.invites.projectId} is null`,
          ),
        );
      await audit(tx, actor, { action: 'org.member_add', orgId, target: `${email} as ${role}` });
    });
    return { outcome: 'added', email, role };
  }

  const { token, hash } = newToken('invite');
  await db.transaction(async (tx) => {
    await tx
      .delete(schema.invites)
      .where(
        and(
          eq(schema.invites.orgId, orgId),
          eq(schema.invites.email, email),
          sql`${schema.invites.projectId} is null`,
        ),
      );
    await tx.insert(schema.invites).values({
      orgId,
      orgRole: role,
      projectId: null,
      email,
      // The project role column is unused for an org-only invite.
      role: 'viewer',
      tokenHash: hash,
      invitedBy: actor.user.id,
      via: actor.via,
      expiresAt: new Date(Date.now() + INVITE_TTL_MS),
    });
    await audit(tx, actor, { action: 'org.invite', orgId, target: `${email} as ${role}` });
  });
  const url = inviteUrl(deps, token, email);
  const emailed = await deps.mailer.sendInvite(
    email,
    actor.user.email,
    { kind: 'organization', name: org.name },
    url,
  );
  return { outcome: 'invited', email, role, emailed, inviteUrl: emailed ? undefined : url };
}

async function countOrgOwners(db: Db | Tx, orgId: string): Promise<number> {
  const [row] = await db
    .select({ n: count() })
    .from(schema.orgMembers)
    .where(and(eq(schema.orgMembers.orgId, orgId), eq(schema.orgMembers.role, 'owner')));
  return row?.n ?? 0;
}

async function findOrgMember(db: Db | Tx, orgId: string, userId: string) {
  const [row] = await db
    .select({ role: schema.orgMembers.role, email: schema.users.email })
    .from(schema.orgMembers)
    .innerJoin(schema.users, eq(schema.users.id, schema.orgMembers.userId))
    .where(and(eq(schema.orgMembers.orgId, orgId), eq(schema.orgMembers.userId, userId)))
    .limit(1);
  if (!row) throw notFound('member not found');
  return row;
}

export async function setOrgMemberRole(
  deps: Deps,
  actor: Actor,
  orgId: string,
  userId: string,
  role: OrgRole,
): Promise<void> {
  await deps.db.transaction(async (tx) => {
    const { org } = await requireOrgRole(tx, orgId, actor.user.id, 'owner');
    refusePersonal(org);
    await lockOrg(tx, orgId);
    const target = await findOrgMember(tx, orgId, userId);
    if (target.role === role) return;
    if (target.role === 'owner' && (await countOrgOwners(tx, orgId)) <= 1) {
      throw forbidden('an organization needs at least one owner', 'owner_required');
    }
    await tx
      .update(schema.orgMembers)
      .set({ role })
      .where(and(eq(schema.orgMembers.orgId, orgId), eq(schema.orgMembers.userId, userId)));
    await audit(tx, actor, {
      action: 'org.member_role',
      orgId,
      target: `${target.email} to ${role}`,
    });
  });
}

/**
 * Removes someone from the org (or lets them leave), along with every project
 * membership they hold in it. Projects where they held the key are flagged so
 * the next owner client replaces it.
 */
export async function removeOrgMember(
  deps: Deps,
  actor: Actor,
  orgId: string,
  userId: string,
): Promise<{ email: string; rotated: number }> {
  return deps.db.transaction(async (tx) => {
    const leaving = userId === actor.user.id;
    // Leaving is allowed without two-factor login, so nobody is stuck in a blocked org.
    await requireOrgRole(tx, orgId, actor.user.id, leaving ? 'member' : 'owner', {
      skipTwoFactor: leaving,
    });
    await lockOrg(tx, orgId);
    const target = await findOrgMember(tx, orgId, userId);
    if (target.role === 'owner' && (await countOrgOwners(tx, orgId)) <= 1) {
      throw forbidden(
        leaving
          ? 'you are the only owner of this organization; make someone else owner first, or delete it'
          : 'an organization needs at least one owner',
        'owner_required',
      );
    }

    // Lock their projects first (the same lock member changes take), then count keyed
    // owners, so a concurrent change cannot slip between the count and the removal.
    await tx
      .select({ id: schema.projects.id })
      .from(schema.projects)
      .where(
        and(
          eq(schema.projects.orgId, orgId),
          sql`${schema.projects.id} in (select ${schema.projectMembers.projectId} from ${schema.projectMembers} where ${schema.projectMembers.userId} = ${userId})`,
        ),
      )
      .for('update');
    const memberships = await tx
      .select({
        projectId: schema.projectMembers.projectId,
        projectName: schema.projects.name,
        role: schema.projectMembers.role,
        status: schema.projectMembers.status,
        keyedOwners: sql<number>`(select count(*)::int from ${schema.projectMembers} pm where pm.project_id = ${schema.projects.id} and pm.role = 'owner' and pm.status = 'active')`,
      })
      .from(schema.projectMembers)
      .innerJoin(schema.projects, eq(schema.projects.id, schema.projectMembers.projectId))
      .where(and(eq(schema.projects.orgId, orgId), eq(schema.projectMembers.userId, userId)));
    const soleOwner = memberships.filter(
      (m) => m.role === 'owner' && m.status === 'active' && m.keyedOwners <= 1,
    );
    if (soleOwner.length > 0) {
      throw forbidden(
        `${leaving ? 'you are' : `${target.email} is`} the only owner holding the key of ` +
          `${soleOwner.map((m) => `"${m.projectName}"`).join(', ')}; ` +
          'make someone else owner there first, or delete those projects',
        'owner_required',
      );
    }

    const projectIds = memberships.map((m) => m.projectId);
    if (projectIds.length > 0) {
      await tx
        .delete(schema.projectMembers)
        .where(
          and(
            eq(schema.projectMembers.userId, userId),
            inArray(schema.projectMembers.projectId, projectIds),
          ),
        );
    }
    await dropSharesOf(tx, userId, projectIds);
    const keyed = memberships.filter((m) => m.status === 'active').map((m) => m.projectId);
    if (keyed.length > 0) {
      await tx
        .update(schema.projects)
        .set({ needsRotation: true })
        .where(inArray(schema.projects.id, keyed));
    }
    await tx
      .delete(schema.orgMembers)
      .where(and(eq(schema.orgMembers.orgId, orgId), eq(schema.orgMembers.userId, userId)));
    await audit(tx, actor, {
      action: leaving ? 'org.member_leave' : 'org.member_remove',
      orgId,
      target: target.email,
    });
    return { email: target.email, rotated: keyed.length };
  });
}

export async function revokeOrgInvite(
  deps: Deps,
  actor: Actor,
  orgId: string,
  inviteId: string,
): Promise<void> {
  await requireOrgRole(deps.db, orgId, actor.user.id, 'owner');
  const [removed] = await deps.db
    .delete(schema.invites)
    .where(and(eq(schema.invites.id, inviteId), eq(schema.invites.orgId, orgId)))
    .returning({ email: schema.invites.email });
  if (!removed) throw notFound('invite not found');
  await audit(deps.db, actor, { action: 'org.invite_revoke', orgId, target: removed.email });
}

export const AUDIT_PAGE_SIZE = 100;
export const AUDIT_MAX_PAGE_SIZE = 200;

/**
 * One page of an org's audit log, newest first: org events plus every event of
 * its projects, including projects that have since been deleted.
 */
export async function orgAudit(
  db: Db | Tx,
  actor: Actor,
  orgId: string,
  query: AuditQuery = {},
): Promise<AuditPage> {
  const { role } = await requireOrgRole(db, orgId, actor.user.id, 'member');
  const log = schema.auditLog;
  const conditions: SQL[] = [eq(log.orgId, orgId)];
  // Owners see everything; a member sees only what they did, from any channel (web, CLI,
  // or an agent over MCP), since their agents act as them.
  if (role !== 'owner') conditions.push(eq(log.actorId, actor.user.id));
  if (query.projectId) conditions.push(eq(log.projectId, query.projectId));
  if (query.projectName) {
    // A deleted project's events keep its name but have lost its id.
    conditions.push(isNull(log.projectId), eq(log.projectName, query.projectName));
  }
  if (query.actorId) conditions.push(eq(log.actorId, query.actorId));
  if (query.before) {
    const [cursor] = await db
      .select({ createdAt: log.createdAt, id: log.id })
      .from(log)
      .where(and(eq(log.id, query.before), eq(log.orgId, orgId)))
      .limit(1);
    if (!cursor) throw badRequest('unknown cursor', 'invalid_cursor');
    // Entries can share a timestamp, so the id breaks ties in the same order as the sort.
    conditions.push(sql`(${log.createdAt}, ${log.id}) < (${cursor.createdAt}, ${cursor.id})`);
  }
  const limit = Math.min(query.limit ?? AUDIT_PAGE_SIZE, AUDIT_MAX_PAGE_SIZE);

  const rows = await db
    .select({
      entry: log,
      // A deleted account's events keep the email it had.
      actorEmail: sql<string | null>`coalesce(${schema.users.email}, ${log.actorEmail})`,
      projectName: sql<string | null>`coalesce(${schema.projects.name}, ${log.projectName})`,
    })
    .from(log)
    .leftJoin(schema.users, eq(schema.users.id, log.actorId))
    .leftJoin(schema.projects, eq(schema.projects.id, log.projectId))
    .where(and(...conditions))
    .orderBy(desc(log.createdAt), desc(log.id))
    .limit(limit + 1);

  const page = rows.slice(0, limit);
  return {
    entries: page.map(({ entry, actorEmail, projectName }) => ({
      id: entry.id,
      action: entry.action,
      projectId: entry.projectId,
      projectName,
      actorId: entry.actorId,
      actorEmail,
      via: entry.via,
      target: entry.target,
      createdAt: entry.createdAt.toISOString(),
    })),
    nextCursor: rows.length > limit ? page[page.length - 1]!.entry.id : null,
  };
}

/** The projects and people that appear in an org's audit log, to filter it by. */
export async function orgAuditFilters(
  db: Db | Tx,
  actor: Actor,
  orgId: string,
): Promise<AuditFilters> {
  const { role } = await requireOrgRole(db, orgId, actor.user.id, 'member');
  const log = schema.auditLog;
  if (role !== 'owner') {
    // Only the projects in their own entries, and only themselves as an actor.
    const own = await db
      .selectDistinct({
        id: log.projectId,
        name: sql<string>`coalesce(${schema.projects.name}, ${log.projectName})`,
      })
      .from(log)
      .leftJoin(schema.projects, eq(schema.projects.id, log.projectId))
      .where(and(eq(log.orgId, orgId), eq(log.actorId, actor.user.id), isNotNull(log.projectName)));
    own.sort((a, b) => a.name.localeCompare(b.name));
    return {
      projects: own.map((p) => ({ id: p.id, name: p.name, deleted: p.id === null })),
      actors: [{ id: actor.user.id, email: actor.user.email }],
    };
  }
  const live = await db
    .select({ id: schema.projects.id, name: schema.projects.name })
    .from(schema.projects)
    .where(eq(schema.projects.orgId, orgId))
    .orderBy(schema.projects.name);
  const deleted = await db
    .selectDistinct({ name: log.projectName })
    .from(log)
    .where(and(eq(log.orgId, orgId), isNull(log.projectId), isNotNull(log.projectName)))
    .orderBy(log.projectName);
  const actors = await db
    .selectDistinct({ id: schema.users.id, email: schema.users.email })
    .from(log)
    .innerJoin(schema.users, eq(schema.users.id, log.actorId))
    .where(eq(log.orgId, orgId))
    .orderBy(schema.users.email);
  return {
    projects: [
      ...live.map((p) => ({ id: p.id, name: p.name, deleted: false })),
      ...deleted.map((p) => ({ id: null, name: p.name!, deleted: true })),
    ],
    actors,
  };
}
