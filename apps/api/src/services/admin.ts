import type { AdminUser } from '@crypwt/shared';
import { and, eq, inArray, ne, sql, type SQL } from 'drizzle-orm';
import type { Actor, Deps, UserRow } from '../context';
import type { Db, Tx } from '../db';
import { schema } from '../db';
import { audit } from '../lib/audit';
import { forbidden, notFound } from '../lib/http';

export function requireAdmin(actor: Actor): void {
  if (!actor.user.isAdmin) throw forbidden('instance admin only');
}

const u = schema.users;

/**
 * Projects this user is the only keyed owner of while other people are members too.
 * Deleting the user would leave those people unable to get the key, so they block deletion.
 */
const blockingProjects = sql<string[]>`coalesce((
  select array_agg(p.name order by p.name) from project_members pm
  join projects p on p.id = pm.project_id
  where pm.user_id = users.id and pm.role = 'owner' and pm.status = 'active'
    and (select count(*) from project_members x
         where x.project_id = pm.project_id and x.role = 'owner' and x.status = 'active') = 1
    and (select count(*) from project_members x where x.project_id = pm.project_id) > 1
), '{}')`;

/** Organizations where this user is the only owner while other people are members too. */
const blockingOrgs = sql<string[]>`coalesce((
  select array_agg(o.name order by o.name) from org_members om
  join organizations o on o.id = om.org_id
  where om.user_id = users.id and om.role = 'owner'
    and (select count(*) from org_members x where x.org_id = om.org_id and x.role = 'owner') = 1
    and (select count(*) from org_members x where x.org_id = om.org_id) > 1
), '{}')`;

async function selectUsers(db: Db | Tx, where?: SQL): Promise<AdminUser[]> {
  const rows = await db
    .select({
      user: u,
      passkeys: sql<number>`(select count(*)::int from passkeys where user_id = users.id)`,
      orgs: sql<number>`(select count(*)::int from org_members where user_id = users.id)`,
      projects: sql<number>`(select count(*)::int from project_members where user_id = users.id)`,
      lastActiveAt: sql<string | null>`(select max(last_used_at) from sessions
        where user_id = users.id and kind in ('web', 'cli'))`,
      soleKeyedOwnerOf: blockingProjects,
      soleOrgOwnerOf: blockingOrgs,
    })
    .from(u)
    .where(where)
    .orderBy(u.email);
  return rows.map((r) => ({
    id: r.user.id,
    email: r.user.email,
    isAdmin: r.user.isAdmin,
    totpEnabled: r.user.totpEnabled,
    passkeys: r.passkeys,
    orgs: r.orgs,
    projects: r.projects,
    soleKeyedOwnerOf: r.soleKeyedOwnerOf,
    soleOrgOwnerOf: r.soleOrgOwnerOf,
    lastActiveAt: r.lastActiveAt ? new Date(r.lastActiveAt).toISOString() : null,
    disabledAt: r.user.disabledAt?.toISOString() ?? null,
    createdAt: r.user.createdAt.toISOString(),
  }));
}

export async function listUsers(db: Db, actor: Actor): Promise<AdminUser[]> {
  requireAdmin(actor);
  return selectUsers(db);
}

async function getUser(db: Db | Tx, userId: string): Promise<AdminUser> {
  const [user] = await selectUsers(db, eq(u.id, userId));
  if (!user) throw notFound('user not found');
  return user;
}

/** Ends every session of a user and forgets their unlocked keys. */
async function endSessions(deps: Deps, db: Db | Tx, userId: string): Promise<void> {
  const ended = await db
    .delete(schema.sessions)
    .where(eq(schema.sessions.userId, userId))
    .returning({ id: schema.sessions.id });
  for (const { id } of ended) await deps.unlocks.delete(id);
}

export async function disableUser(deps: Deps, actor: Actor, userId: string): Promise<AdminUser> {
  requireAdmin(actor);
  if (userId === actor.user.id) throw forbidden('you cannot disable your own account');
  return deps.db.transaction(async (tx) => {
    const [target] = await tx
      .update(u)
      .set({ disabledAt: sql`coalesce(${u.disabledAt}, now())` })
      .where(eq(u.id, userId))
      .returning({ email: u.email });
    if (!target) throw notFound('user not found');
    // API tokens are kept so re-enabling restores them; they are refused while disabled.
    await endSessions(deps, tx, userId);
    await audit(tx, actor, { action: 'admin.user_disable', target: target.email });
    return getUser(tx, userId);
  });
}

export async function enableUser(deps: Deps, actor: Actor, userId: string): Promise<AdminUser> {
  requireAdmin(actor);
  return deps.db.transaction(async (tx) => {
    const [target] = await tx
      .update(u)
      .set({ disabledAt: null })
      .where(eq(u.id, userId))
      .returning({ email: u.email });
    if (!target) throw notFound('user not found');
    await audit(tx, actor, { action: 'admin.user_enable', target: target.email });
    return getUser(tx, userId);
  });
}

/**
 * Deletes an account: by an instance admin, or by the person themselves after re-entering
 * their password.
 *
 * Projects and organizations that only this person belongs to go with them; nobody else
 * could ever decrypt those projects. Refused while the person is the only keyed owner of a
 * project, or the only owner of an organization, that other people still use. Every other
 * project they held the key of is flagged so its key is replaced.
 */
export async function deleteUser(
  deps: Deps,
  actor: Actor,
  userId: string,
  /**
   * `self` only after the caller re-entered their password (the account route does that).
   * The admin route never deletes the caller's own account, so it cannot skip that step.
   */
  how: 'self' | 'admin',
): Promise<void> {
  const self = how === 'self';
  if (self) {
    if (userId !== actor.user.id) throw forbidden('can only delete your own account');
  } else {
    requireAdmin(actor);
    if (userId === actor.user.id) {
      throw forbidden('delete your own account from account settings', 'reauth_required');
    }
  }

  const sessionIds = await deps.db.transaction(async (tx) => {
    const [target] = (await tx.select().from(u).where(eq(u.id, userId)).for('update')) as
      UserRow[] | [];
    if (!target) throw notFound('user not found');

    if (target.isAdmin) {
      const [others] = await tx
        .select({ n: sql<number>`count(*)::int` })
        .from(u)
        .where(and(eq(u.isAdmin, true), ne(u.id, userId)));
      if ((others?.n ?? 0) === 0) {
        throw forbidden(
          'this is the only instance admin; make someone else admin first',
          'admin_required',
        );
      }
    }

    // The same row locks member changes take, so the checks below cannot be raced.
    const memberships = await tx
      .select({
        projectId: schema.projects.id,
        orgId: schema.projects.orgId,
        name: schema.projects.name,
        status: schema.projectMembers.status,
        members: sql<number>`(select count(*)::int from project_members x where x.project_id = ${schema.projects.id})`,
      })
      .from(schema.projectMembers)
      .innerJoin(schema.projects, eq(schema.projects.id, schema.projectMembers.projectId))
      .where(eq(schema.projectMembers.userId, userId))
      .for('update', { of: schema.projects });

    const [blocking] = await tx
      .select({ projects: blockingProjects, orgs: blockingOrgs })
      .from(u)
      .where(eq(u.id, userId));
    const who = self ? 'you are' : `${target.email} is`;
    if (blocking && blocking.projects.length > 0) {
      throw forbidden(
        `${who} the only owner holding the key of ` +
          `${blocking.projects.map((n) => `"${n}"`).join(', ')}; ` +
          'make someone else owner there first, or delete those projects',
        'owner_required',
      );
    }
    if (blocking && blocking.orgs.length > 0) {
      throw forbidden(
        `${who} the only owner of ${blocking.orgs.map((n) => `"${n}"`).join(', ')}; ` +
          'make someone else owner there first',
        'owner_required',
      );
    }

    const action = self ? 'account.delete' : 'admin.user_delete';
    const orgRows = await tx
      .select({
        orgId: schema.orgMembers.orgId,
        name: schema.organizations.name,
        members: sql<number>`(select count(*)::int from org_members x where x.org_id = ${schema.orgMembers.orgId})`,
      })
      .from(schema.orgMembers)
      .innerJoin(schema.organizations, eq(schema.organizations.id, schema.orgMembers.orgId))
      .where(eq(schema.orgMembers.userId, userId));
    const soloOrgs = orgRows.filter((o) => o.members === 1);
    const soloOrgIds = new Set(soloOrgs.map((o) => o.orgId));

    // Projects only this person can open are unreadable once they are gone.
    const soloProjects = memberships.filter((m) => m.members === 1);
    for (const project of soloProjects) {
      await tx.delete(schema.projects).where(eq(schema.projects.id, project.projectId));
      if (!soloOrgIds.has(project.orgId)) {
        await audit(tx, actor, {
          action: 'project.delete',
          orgId: project.orgId,
          target: `${project.name} (with ${target.email})`,
        });
      }
    }
    // An org of their own can only hold projects of their own, which are gone by now.
    if (soloOrgs.length > 0) {
      await tx
        .delete(schema.organizations)
        .where(inArray(schema.organizations.id, [...soloOrgIds]));
    }

    const keyed = memberships
      .filter((m) => m.members > 1 && m.status === 'active')
      .map((m) => m.projectId);
    if (keyed.length > 0) {
      await tx
        .update(schema.projects)
        .set({ needsRotation: true })
        .where(inArray(schema.projects.id, keyed));
    }

    // Org owners see the departure in their log; the instance entry has no org.
    for (const org of orgRows.filter((o) => !soloOrgIds.has(o.orgId))) {
      await audit(tx, actor, { action, orgId: org.orgId, target: target.email });
    }
    await audit(tx, actor, { action, target: target.email });

    const ended = await tx
      .delete(schema.sessions)
      .where(eq(schema.sessions.userId, userId))
      .returning({ id: schema.sessions.id });
    // Memberships, tokens, passkeys and their share links go with the row.
    await tx.delete(u).where(eq(u.id, userId));
    return ended.map((s) => s.id);
  });
  for (const id of sessionIds) await deps.unlocks.delete(id);
}
