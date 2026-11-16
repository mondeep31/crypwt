import { roleAtLeast, type MemberStatus, type Project, type Role } from '@crypwt/shared';
import { and, count, eq, sql } from 'drizzle-orm';
import type { Db, Tx } from '../db';
import { schema } from '../db';
import { forbidden, notFound } from '../lib/http';

export interface Membership {
  project: typeof schema.projects.$inferSelect;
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
}

/**
 * The single authorization gate for project-scoped data.
 * A caller who is not a member gets "not found", never "forbidden".
 */
export async function requireMembership(
  db: Db | Tx,
  projectId: string,
  userId: string,
  rule: AccessRule,
): Promise<Membership> {
  const [row] = await db
    .select({ project: schema.projects, member: schema.projectMembers })
    .from(schema.projectMembers)
    .innerJoin(schema.projects, eq(schema.projects.id, schema.projectMembers.projectId))
    .where(
      and(eq(schema.projectMembers.projectId, projectId), eq(schema.projectMembers.userId, userId)),
    )
    .limit(1);
  if (!row) throw notFound('project not found');
  if (row.member.status !== 'active' && !rule.allowPending) {
    throw forbidden('your access is waiting for a key handover', 'pending_key');
  }
  if (!roleAtLeast(row.member.role, rule.role)) {
    throw forbidden(`requires the ${rule.role} role`, 'insufficient_role');
  }
  return {
    project: row.project,
    role: row.member.role,
    status: row.member.status,
    wrappedProjectKey: row.member.wrappedProjectKey,
  };
}

export async function listProjects(
  db: Db | Tx,
  userId: string,
  projectId?: string,
): Promise<Project[]> {
  const rows = await db
    .select({
      project: schema.projects,
      member: schema.projectMembers,
      secretCount: sql<number>`(select count(*)::int from ${schema.secrets} where ${schema.secrets.projectId} = ${schema.projects.id})`,
      memberCount: sql<number>`(select count(*)::int from ${schema.projectMembers} pm where pm.project_id = ${schema.projects.id})`,
    })
    .from(schema.projectMembers)
    .innerJoin(schema.projects, eq(schema.projects.id, schema.projectMembers.projectId))
    .where(
      projectId
        ? and(
            eq(schema.projectMembers.userId, userId),
            eq(schema.projectMembers.projectId, projectId),
          )
        : eq(schema.projectMembers.userId, userId),
    )
    .orderBy(schema.projects.name);
  return rows.map(({ project, member, secretCount, memberCount }) => ({
    id: project.id,
    name: project.name,
    description: project.description,
    keyVersion: project.keyVersion,
    needsRotation: project.needsRotation,
    role: member.role,
    status: member.status,
    wrappedProjectKey: member.wrappedProjectKey,
    secretCount,
    memberCount,
    createdAt: project.createdAt.toISOString(),
  }));
}

export async function getProject(db: Db | Tx, userId: string, projectId: string): Promise<Project> {
  const [project] = await listProjects(db, userId, projectId);
  if (!project) throw notFound('project not found');
  return project;
}

export async function countOwners(db: Db | Tx, projectId: string): Promise<number> {
  const [row] = await db
    .select({ n: count() })
    .from(schema.projectMembers)
    .where(
      and(eq(schema.projectMembers.projectId, projectId), eq(schema.projectMembers.role, 'owner')),
    );
  return row?.n ?? 0;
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
