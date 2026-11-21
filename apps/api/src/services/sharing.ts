import {
  resolvePolicy,
  type AssignableRole,
  type Invite,
  type KeyRequest,
  type Member,
  type MembersResponse,
  type ShareResponse,
} from '@crypwt/shared';
import { and, eq, inArray } from 'drizzle-orm';
import { alias } from 'drizzle-orm/pg-core';
import type { Actor, Deps } from '../context';
import type { Db, Tx } from '../db';
import { schema } from '../db';
import { audit } from '../lib/audit';
import { badRequest, conflict, forbidden, notFound } from '../lib/http';
import { newToken } from '../lib/secrets';
import { dropSharesOf } from './shares';
import {
  isLastKeyedOwner,
  LAST_OWNER_MESSAGE,
  lockProject,
  requireEmailAllowed,
  requireMembership,
  requireProjectManager,
} from './access';

export const INVITE_TTL_MS = 14 * 24 * 60 * 60_000;

export function inviteUrl(deps: Deps, token: string, email: string): string {
  const url = new URL('/register', deps.config.webOrigin);
  url.searchParams.set('invite', token);
  url.searchParams.set('email', email);
  return url.toString();
}

/**
 * Grants a role on a project to an email address.
 *
 * The server can record the grant but cannot produce the recipient's copy of the
 * project key. A registered recipient becomes a `pending_key` member; an
 * unregistered one gets an invite that turns into the same thing at signup.
 * Either way a member's client completes the handover.
 */
export async function shareProject(
  deps: Deps,
  actor: Actor,
  projectId: string,
  email: string,
  role: AssignableRole,
): Promise<ShareResponse> {
  const { db } = deps;
  const management = await requireProjectManager(db, projectId, actor.user.id);
  if (management.org.personal) {
    throw forbidden('a personal vault cannot be shared', 'personal_vault');
  }
  if (actor.via === 'mcp' && resolvePolicy(management.org.policy).agentShares === 'off') {
    throw forbidden(
      `${management.org.name} does not let agents share projects; share it from the dashboard or CLI instead`,
      'agent_shares_disabled',
    );
  }
  if (email === actor.user.email && management.role) {
    throw badRequest('you already have access to this project');
  }
  requireEmailAllowed(management.org, email);

  const [recipient] = await db
    .select({ id: schema.users.id })
    .from(schema.users)
    .where(eq(schema.users.email, email))
    .limit(1);

  if (recipient) {
    await db.transaction(async (tx) => {
      const inserted = await tx
        .insert(schema.projectMembers)
        .values({
          projectId,
          userId: recipient.id,
          role,
          status: 'pending_key',
          grantedBy: actor.user.id,
          grantedVia: actor.via,
        })
        .onConflictDoNothing()
        .returning({ userId: schema.projectMembers.userId });
      if (inserted.length === 0) throw conflict(`${email} already has access`, 'already_member');
      // An invite left from before they registered (e.g. without the link) is now moot.
      await tx
        .delete(schema.invites)
        .where(and(eq(schema.invites.projectId, projectId), eq(schema.invites.email, email)));
      await joinOrg(tx, management.project.orgId, recipient.id);
      await audit(tx, actor, { action: 'member.share', projectId, target: `${email} as ${role}` });
    });
    return { outcome: 'shared', email, role };
  }

  const { token, hash } = newToken('invite');
  await db.transaction(async (tx) => {
    // Re-inviting replaces the earlier link, so only the newest one works.
    await tx
      .delete(schema.invites)
      .where(and(eq(schema.invites.projectId, projectId), eq(schema.invites.email, email)));
    await tx.insert(schema.invites).values({
      projectId,
      orgId: management.project.orgId,
      orgRole: 'member',
      email,
      role,
      tokenHash: hash,
      invitedBy: actor.user.id,
      via: actor.via,
      expiresAt: new Date(Date.now() + INVITE_TTL_MS),
    });
    await audit(tx, actor, { action: 'member.invite', projectId, target: `${email} as ${role}` });
  });

  const url = inviteUrl(deps, token, email);
  const emailed = await deps.mailer.sendInvite(
    email,
    actor.user.email,
    { kind: 'project', name: management.project.name },
    url,
  );
  return { outcome: 'invited', email, role, emailed, inviteUrl: emailed ? undefined : url };
}

/** Lets an instance admin allow an email to register without attaching it to a project. */
export async function inviteToInstance(
  deps: Deps,
  actor: Actor,
  email: string,
): Promise<ShareResponse> {
  if (!actor.user.isAdmin) throw forbidden('instance admin only');
  const [existing] = await deps.db
    .select({ id: schema.users.id })
    .from(schema.users)
    .where(eq(schema.users.email, email))
    .limit(1);
  if (existing) throw conflict(`${email} already has an account`, 'email_taken');

  const { token, hash } = newToken('invite');
  await deps.db.insert(schema.invites).values({
    projectId: null,
    email,
    role: 'viewer',
    tokenHash: hash,
    invitedBy: actor.user.id,
    via: actor.via,
    expiresAt: new Date(Date.now() + INVITE_TTL_MS),
  });
  await audit(deps.db, actor, { action: 'instance.invite', target: email });
  const url = inviteUrl(deps, token, email);
  const emailed = await deps.mailer.sendInvite(email, actor.user.email, null, url);
  return {
    outcome: 'invited',
    email,
    role: 'viewer',
    emailed,
    inviteUrl: emailed ? undefined : url,
  };
}

/** Adds a user to an org as a plain member unless they already belong to it. */
export async function joinOrg(db: Db | Tx, orgId: string, userId: string): Promise<void> {
  await db
    .insert(schema.orgMembers)
    .values({ orgId, userId, role: 'member' })
    .onConflictDoNothing();
}

/** Project members and the org's owners may see who has access. */
async function requireProjectVisible(db: Db | Tx, projectId: string, userId: string) {
  const [member] = await db
    .select({ userId: schema.projectMembers.userId })
    .from(schema.projectMembers)
    .where(
      and(eq(schema.projectMembers.projectId, projectId), eq(schema.projectMembers.userId, userId)),
    )
    .limit(1);
  if (!member) await requireProjectManager(db, projectId, userId);
}

export async function listMembers(
  db: Db | Tx,
  actor: Actor,
  projectId: string,
): Promise<MembersResponse> {
  await requireProjectVisible(db, projectId, actor.user.id);
  const memberRows = await db
    .select({
      member: schema.projectMembers,
      email: schema.users.email,
      publicKey: schema.users.publicKey,
    })
    .from(schema.projectMembers)
    .innerJoin(schema.users, eq(schema.users.id, schema.projectMembers.userId))
    .where(eq(schema.projectMembers.projectId, projectId))
    .orderBy(schema.projectMembers.createdAt);
  const inviteRows = await db
    .select()
    .from(schema.invites)
    .where(eq(schema.invites.projectId, projectId))
    .orderBy(schema.invites.createdAt);

  const members: Member[] = memberRows.map(({ member, email, publicKey }) => ({
    userId: member.userId,
    email,
    role: member.role,
    status: member.status,
    publicKey,
    grantedVia: member.grantedVia,
    createdAt: member.createdAt.toISOString(),
  }));
  const invites: Invite[] = inviteRows.map((invite) => ({
    id: invite.id,
    email: invite.email,
    role: invite.role,
    via: invite.via,
    createdAt: invite.createdAt.toISOString(),
    expiresAt: invite.expiresAt.toISOString(),
  }));
  return { members, invites };
}

/**
 * Removes a member, or lets a member leave. If the person held the key, the
 * project is flagged so the next admin client replaces it.
 */
export async function removeMember(
  deps: Deps,
  actor: Actor,
  projectId: string,
  targetUserId: string,
): Promise<{ email: string; rotationNeeded: boolean }> {
  return deps.db.transaction(async (tx) => {
    const leaving = targetUserId === actor.user.id;
    await lockProject(tx, projectId, 'update');
    if (leaving) {
      await requireMembership(tx, projectId, actor.user.id, {
        role: 'viewer',
        allowPending: true,
        skipTwoFactor: true,
      });
    } else {
      await requireProjectManager(tx, projectId, actor.user.id);
    }
    const [target] = await tx
      .select({ member: schema.projectMembers, email: schema.users.email })
      .from(schema.projectMembers)
      .innerJoin(schema.users, eq(schema.users.id, schema.projectMembers.userId))
      .where(
        and(
          eq(schema.projectMembers.projectId, projectId),
          eq(schema.projectMembers.userId, targetUserId),
        ),
      )
      .limit(1);
    if (!target) throw notFound('member not found');
    if (await isLastKeyedOwner(tx, projectId, target.member)) {
      throw forbidden(LAST_OWNER_MESSAGE, 'owner_required');
    }

    await tx
      .delete(schema.projectMembers)
      .where(
        and(
          eq(schema.projectMembers.projectId, projectId),
          eq(schema.projectMembers.userId, targetUserId),
        ),
      );
    // Their one-time links into this project stop working with their access.
    await dropSharesOf(tx, targetUserId, [projectId]);
    const rotationNeeded = target.member.status === 'active';
    if (rotationNeeded) {
      await tx
        .update(schema.projects)
        .set({ needsRotation: true })
        .where(eq(schema.projects.id, projectId));
    }
    await audit(tx, actor, {
      action: leaving ? 'member.leave' : 'member.remove',
      projectId,
      target: target.email,
    });
    return { email: target.email, rotationNeeded };
  });
}

export async function revokeInvite(
  deps: Deps,
  actor: Actor,
  projectId: string,
  inviteId: string,
): Promise<string> {
  await requireProjectManager(deps.db, projectId, actor.user.id);
  const [removed] = await deps.db
    .delete(schema.invites)
    .where(and(eq(schema.invites.id, inviteId), eq(schema.invites.projectId, projectId)))
    .returning({ email: schema.invites.email });
  if (!removed) throw notFound('invite not found');
  await audit(deps.db, actor, { action: 'member.invite_revoke', projectId, target: removed.email });
  return removed.email;
}

/** Grants awaiting a key in projects where the caller is able to hand it over. */
export async function listKeyRequests(db: Db | Tx, userId: string): Promise<KeyRequest[]> {
  const mine = await db
    .select({ projectId: schema.projectMembers.projectId })
    .from(schema.projectMembers)
    .where(
      and(
        eq(schema.projectMembers.userId, userId),
        eq(schema.projectMembers.status, 'active'),
        eq(schema.projectMembers.role, 'owner'),
      ),
    );
  if (mine.length === 0) return [];

  const granter = alias(schema.users, 'granter');
  const rows = await db
    .select({
      member: schema.projectMembers,
      project: schema.projects,
      email: schema.users.email,
      publicKey: schema.users.publicKey,
      grantedByEmail: granter.email,
      orgPolicy: schema.organizations.policy,
    })
    .from(schema.projectMembers)
    .innerJoin(schema.projects, eq(schema.projects.id, schema.projectMembers.projectId))
    .innerJoin(schema.organizations, eq(schema.organizations.id, schema.projects.orgId))
    .innerJoin(schema.users, eq(schema.users.id, schema.projectMembers.userId))
    .leftJoin(granter, eq(granter.id, schema.projectMembers.grantedBy))
    .where(
      and(
        eq(schema.projectMembers.status, 'pending_key'),
        inArray(
          schema.projectMembers.projectId,
          mine.map((m) => m.projectId),
        ),
      ),
    )
    .orderBy(schema.projectMembers.createdAt);

  return rows.map((row) => ({
    projectId: row.project.id,
    projectName: row.project.name,
    keyVersion: row.project.keyVersion,
    userId: row.member.userId,
    email: row.email,
    role: row.member.role,
    publicKey: row.publicKey,
    grantedVia: row.member.grantedVia,
    grantedByEmail: row.grantedByEmail,
    // The org wants a person to approve every grant an agent made, whatever the owner's own setting.
    confirmRequired:
      row.member.grantedVia === 'mcp' && resolvePolicy(row.orgPolicy).agentShares === 'confirm',
    createdAt: row.member.createdAt.toISOString(),
  }));
}
