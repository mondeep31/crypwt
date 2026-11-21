import {
  emailAllowed,
  resolvePolicy,
  roleAtLeast,
  type OrgPolicyPatch,
  type MemberStatus,
  type OrgRole,
  type Project,
  type Role,
} from '@crypwt/shared';
import { and, count, eq, isNotNull, or, sql, type SQL } from 'drizzle-orm';
import type { Db, Tx } from '../db';
import { schema } from '../db';
import { forbidden, notFound } from '../lib/http';

type ProjectRow = typeof schema.projects.$inferSelect;
type OrgRow = typeof schema.organizations.$inferSelect;

/** The parts of an org that gates and policies look at. */
export interface OrgSummary {
  name: string;
  policy: OrgPolicyPatch;
  personal: boolean;
}

const orgSummaryColumns = {
  name: schema.organizations.name,
  policy: schema.organizations.policy,
  personal: schema.organizations.personal,
};

export interface Membership {
  project: ProjectRow;
  org: OrgSummary;
  role: Role;
  status: MemberStatus;
  wrappedProjectKey: string | null;
}

export interface AccessRule {
  role: Role;
  /**
   * Pending members were granted access but hold no key yet. They may read
   * metadata; everything else waits until a client has keyed them.
   */
  allowPending?: boolean;
  /** Skip the org's two-factor requirement (only for leaving). */
  skipTwoFactor?: boolean;
}

export interface OrgAccessOptions {
  /**
   * Skip the org's two-factor requirement. Only for reading the org itself, changing its
   * policy and leaving it, so a member without two-factor login can still get out of a
   * blocked state and a lone owner cannot lock everyone out.
   */
  skipTwoFactor?: boolean;
}

/**
 * Enforces an org's `require2fa` policy: the user needs TOTP or at least one passkey.
 * Checked on every org- or project-scoped gate except the few listed in `OrgAccessOptions`.
 */
export async function requireTwoFactor(
  db: Db | Tx,
  org: Pick<OrgRow, 'name' | 'policy'>,
  userId: string,
): Promise<void> {
  if (!resolvePolicy(org.policy).require2fa) return;
  const [user] = await db
    .select({
      totpEnabled: schema.users.totpEnabled,
      passkeys: sql<number>`(select count(*)::int from ${schema.passkeys} pk where pk.user_id = ${userId})`,
    })
    .from(schema.users)
    .where(eq(schema.users.id, userId))
    .limit(1);
  if (user && (user.totpEnabled || user.passkeys > 0)) return;
  throw forbidden(
    `${org.name} requires two-factor login; turn it on in account settings`,
    'mfa_required',
  );
}

/** What a project manager (project owner or org owner) is acting with. */
export interface Management {
  project: ProjectRow;
  org: OrgSummary;
  /** Null when the caller manages the project as org owner without being a member. */
  role: Role | null;
  orgRole: OrgRole | null;
}

export async function orgRoleOf(db: Db | Tx, orgId: string, userId: string) {
  const [row] = await db
    .select({ role: schema.orgMembers.role })
    .from(schema.orgMembers)
    .where(and(eq(schema.orgMembers.orgId, orgId), eq(schema.orgMembers.userId, userId)))
    .limit(1);
  return row?.role ?? null;
}

/** Org-scoped gate. Non-members get "not found", never "forbidden". */
export async function requireOrgRole(
  db: Db | Tx,
  orgId: string,
  userId: string,
  minimum: OrgRole,
  options: OrgAccessOptions = {},
): Promise<{ org: OrgRow; role: OrgRole }> {
  const [row] = await db
    .select({ org: schema.organizations, role: schema.orgMembers.role })
    .from(schema.orgMembers)
    .innerJoin(schema.organizations, eq(schema.organizations.id, schema.orgMembers.orgId))
    .where(and(eq(schema.orgMembers.orgId, orgId), eq(schema.orgMembers.userId, userId)))
    .limit(1);
  if (!row) throw notFound('organization not found');
  if (minimum === 'owner' && row.role !== 'owner') {
    throw forbidden('requires the org owner role', 'insufficient_role');
  }
  if (!options.skipTwoFactor) await requireTwoFactor(db, row.org, userId);
  return row;
}

/**
 * The gate for anything that needs the project key or project membership:
 * reading and writing secrets, key handover, rotation.
 * A caller who is not a member gets "not found", except an org owner, who is
 * told plainly that managing a project does not let them read it.
 */
export async function requireMembership(
  db: Db | Tx,
  projectId: string,
  userId: string,
  rule: AccessRule,
): Promise<Membership> {
  const [row] = await db
    .select({
      project: schema.projects,
      member: schema.projectMembers,
      org: orgSummaryColumns,
    })
    .from(schema.projectMembers)
    .innerJoin(schema.projects, eq(schema.projects.id, schema.projectMembers.projectId))
    .innerJoin(schema.organizations, eq(schema.organizations.id, schema.projects.orgId))
    .where(
      and(eq(schema.projectMembers.projectId, projectId), eq(schema.projectMembers.userId, userId)),
    )
    .limit(1);
  if (!row) {
    const project = await findProject(db, projectId);
    if (project && (await orgRoleOf(db, project.orgId, userId)) === 'owner') {
      throw forbidden(
        'you manage this project as org owner but are not a member, so you cannot read it',
        'no_project_key',
      );
    }
    throw notFound('project not found');
  }
  if (row.member.status !== 'active' && !rule.allowPending) {
    throw forbidden('your access is waiting for a key handover', 'pending_key');
  }
  if (!roleAtLeast(row.member.role, rule.role)) {
    throw forbidden(`requires the ${rule.role} role`, 'insufficient_role');
  }
  if (!rule.skipTwoFactor) await requireTwoFactor(db, row.org, userId);
  return {
    project: row.project,
    org: row.org,
    role: row.member.role,
    status: row.member.status,
    wrappedProjectKey: row.member.wrappedProjectKey,
  };
}

/**
 * The gate for managing a project without touching its contents: rename,
 * delete, membership, invites, audit. Project owners and org owners pass.
 */
export async function requireProjectManager(
  db: Db | Tx,
  projectId: string,
  userId: string,
): Promise<Management> {
  const project = await findProject(db, projectId);
  if (!project) throw notFound('project not found');
  const [member] = await db
    .select({ role: schema.projectMembers.role })
    .from(schema.projectMembers)
    .where(
      and(eq(schema.projectMembers.projectId, projectId), eq(schema.projectMembers.userId, userId)),
    )
    .limit(1);
  const orgRole = await orgRoleOf(db, project.orgId, userId);
  if (member?.role === 'owner' || orgRole === 'owner') {
    const org = await findOrg(db, project.orgId);
    await requireTwoFactor(db, org, userId);
    return { project, org, role: member?.role ?? null, orgRole };
  }
  if (member) throw forbidden('requires the project owner or org owner role', 'insufficient_role');
  throw notFound('project not found');
}

/** The org's name, policy and kind, for checks that are not membership gates. */
export async function findOrg(db: Db | Tx, orgId: string): Promise<OrgSummary> {
  const [org] = await db
    .select(orgSummaryColumns)
    .from(schema.organizations)
    .where(eq(schema.organizations.id, orgId))
    .limit(1);
  if (!org) throw notFound('organization not found');
  return org;
}

/** Enforces an org's `allowedEmailDomains` when someone new is invited or added. */
export function requireEmailAllowed(org: OrgSummary, email: string): void {
  const policy = resolvePolicy(org.policy);
  if (emailAllowed(policy, email)) return;
  throw forbidden(
    `${org.name} only accepts addresses at ${policy.allowedEmailDomains.join(', ')}`,
    'domain_not_allowed',
  );
}

async function findProject(db: Db | Tx, projectId: string) {
  const [project] = await db
    .select()
    .from(schema.projects)
    .where(eq(schema.projects.id, projectId))
    .limit(1);
  return project;
}

/**
 * Projects the user can see: those they are a member of, plus every project in
 * an org they own (flagged `org_owner` and without a key when not a member).
 */
export async function listProjects(
  db: Db | Tx,
  userId: string,
  filter: { orgId?: string; projectId?: string } = {},
): Promise<Project[]> {
  const conditions: SQL[] = [
    or(isNotNull(schema.projectMembers.userId), eq(schema.orgMembers.role, 'owner'))!,
  ];
  if (filter.orgId) conditions.push(eq(schema.projects.orgId, filter.orgId));
  if (filter.projectId) conditions.push(eq(schema.projects.id, filter.projectId));

  const rows = await db
    .select({
      project: schema.projects,
      orgName: schema.organizations.name,
      personal: schema.organizations.personal,
      member: schema.projectMembers,
      orgRole: schema.orgMembers.role,
      secretCount: sql<number>`(select count(*)::int from ${schema.secrets} where ${schema.secrets.projectId} = ${schema.projects.id})`,
      memberCount: sql<number>`(select count(*)::int from ${schema.projectMembers} pm where pm.project_id = ${schema.projects.id})`,
    })
    .from(schema.projects)
    .innerJoin(schema.organizations, eq(schema.organizations.id, schema.projects.orgId))
    .leftJoin(
      schema.projectMembers,
      and(
        eq(schema.projectMembers.projectId, schema.projects.id),
        eq(schema.projectMembers.userId, userId),
      ),
    )
    .leftJoin(
      schema.orgMembers,
      and(eq(schema.orgMembers.orgId, schema.projects.orgId), eq(schema.orgMembers.userId, userId)),
    )
    .where(and(...conditions))
    .orderBy(schema.organizations.name, schema.projects.name);

  return rows.map(({ project, orgName, personal, member, orgRole, secretCount, memberCount }) => ({
    id: project.id,
    orgId: project.orgId,
    orgName,
    name: project.name,
    description: project.description,
    keyVersion: project.keyVersion,
    needsRotation: project.needsRotation,
    access: member ? 'member' : 'org_owner',
    role: member?.role ?? null,
    orgRole: orgRole ?? null,
    // An org owner outside the project holds no key; "pending_key" keeps clients from trying.
    status: member?.status ?? 'pending_key',
    wrappedProjectKey: member?.wrappedProjectKey ?? null,
    secretCount,
    memberCount,
    personal,
    createdAt: project.createdAt.toISOString(),
  }));
}

export async function getProject(db: Db | Tx, userId: string, projectId: string): Promise<Project> {
  const [project] = await listProjects(db, userId, { projectId });
  if (!project) throw notFound('project not found');
  return project;
}

/**
 * Owners who hold the project key. Only they can hand the key over or replace it,
 * so a project must always keep at least one; an owner still awaiting the key does not count.
 */
export async function countKeyedOwners(db: Db | Tx, projectId: string): Promise<number> {
  const [row] = await db
    .select({ n: count() })
    .from(schema.projectMembers)
    .where(
      and(
        eq(schema.projectMembers.projectId, projectId),
        eq(schema.projectMembers.role, 'owner'),
        eq(schema.projectMembers.status, 'active'),
      ),
    );
  return row?.n ?? 0;
}

/** Whether removing or demoting this member would leave the project without a keyed owner. */
export async function isLastKeyedOwner(
  db: Db | Tx,
  projectId: string,
  member: { role: Role; status: MemberStatus },
): Promise<boolean> {
  return (
    member.role === 'owner' &&
    member.status === 'active' &&
    (await countKeyedOwners(db, projectId)) <= 1
  );
}

export const LAST_OWNER_MESSAGE =
  'a project needs at least one owner who holds its key; make someone else owner first, or delete the project';

/** Serialises changes to an org's owners, so two owners cannot remove each other at once. */
export async function lockOrg(tx: Tx, orgId: string) {
  const [org] = await tx
    .select()
    .from(schema.organizations)
    .where(eq(schema.organizations.id, orgId))
    .for('update');
  if (!org) throw notFound('organization not found');
  return org;
}

/**
 * Writers that depend on the current project key take a shared lock; key rotation
 * takes an exclusive one. That keeps every stored ciphertext under a single key version.
 */
export async function lockProject(tx: Tx, projectId: string, mode: 'share' | 'update') {
  const [project] = await tx
    .select()
    .from(schema.projects)
    .where(eq(schema.projects.id, projectId))
    .for(mode);
  if (!project) throw notFound('project not found');
  return project;
}
