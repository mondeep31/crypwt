import type { Project, WatchedProject } from '@crypwt/shared';
import { and, eq, inArray, or, sql } from 'drizzle-orm';
import type { Db, Tx } from '../db';
import { schema } from '../db';
import { requireMembership } from './access';

const w = schema.projectWatches;

/** Any member, keyed or not, may watch a project to get an email when it changes. */
export async function watchProject(db: Db, userId: string, projectId: string): Promise<void> {
  await requireMembership(db, projectId, userId, { role: 'viewer', allowPending: true });
  await db.insert(w).values({ userId, projectId }).onConflictDoNothing();
}

/** Unwatching needs no access check: it only ever removes the caller's own row. */
export async function unwatchProject(db: Db, userId: string, projectId: string): Promise<void> {
  await db.delete(w).where(and(eq(w.userId, userId), eq(w.projectId, projectId)));
}

/** Watched projects the user can still see (member, or owner of the org). */
export async function listWatches(db: Db | Tx, userId: string): Promise<WatchedProject[]> {
  const rows = await db
    .select({
      projectId: schema.projects.id,
      projectName: schema.projects.name,
      orgId: schema.organizations.id,
      orgName: schema.organizations.name,
    })
    .from(w)
    .innerJoin(schema.projects, eq(schema.projects.id, w.projectId))
    .innerJoin(schema.organizations, eq(schema.organizations.id, schema.projects.orgId))
    .where(
      and(
        eq(w.userId, userId),
        or(
          sql`exists (select 1 from ${schema.projectMembers} pm where pm.project_id = ${w.projectId} and pm.user_id = ${userId})`,
          sql`exists (select 1 from ${schema.orgMembers} om where om.org_id = ${schema.projects.orgId} and om.user_id = ${userId} and om.role = 'owner')`,
        ),
      ),
    )
    .orderBy(schema.organizations.name, schema.projects.name);
  return rows;
}

/** Sets `watching` on projects listed for this user. Kept out of the listing query itself. */
export async function withWatching<T extends Project | Project[]>(
  db: Db | Tx,
  userId: string,
  projects: T,
): Promise<T> {
  const list = Array.isArray(projects) ? projects : [projects];
  if (list.length === 0) return projects;
  const rows = await db
    .select({ projectId: w.projectId })
    .from(w)
    .where(
      and(
        eq(w.userId, userId),
        inArray(
          w.projectId,
          list.map((p) => p.id),
        ),
      ),
    );
  const watched = new Set(rows.map((r) => r.projectId));
  for (const project of list) project.watching = watched.has(project.id);
  return projects;
}
