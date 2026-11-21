import { resolvePolicy } from '@crypwt/shared';
import type {
  CreateShareRequest,
  ShareLinkCreated,
  ShareLinkInfo,
  ShareLinkStatus,
} from '@crypwt/shared';
import { and, count, desc, eq, gt, inArray, lte } from 'drizzle-orm';
import type { Actor, Deps } from '../context';
import type { Db, Tx } from '../db';
import { schema } from '../db';
import { audit, auditLinkOpen } from '../lib/audit';
import { conflict, forbidden, HttpError, notFound } from '../lib/http';
import { requireMembership } from './access';

/** Active links per person; plenty for real use, and a cap on stored ciphertext. */
export const MAX_ACTIVE_SHARES = 50;
const HOUR = 60 * 60_000;

/** A used, revoked or expired link: the same answer for each, so nothing more is revealed. */
const gone = () =>
  new HttpError(410, 'share_gone', 'this link has already been used or has expired');

const shareColumns = {
  share: schema.secretShares,
  projectName: schema.projects.name,
  label: schema.secrets.label,
};

function toInfo(row: {
  share: typeof schema.secretShares.$inferSelect;
  projectName: string;
  label: string;
}): ShareLinkInfo {
  return {
    id: row.share.id,
    projectId: row.share.projectId,
    projectName: row.projectName,
    secretId: row.share.secretId,
    label: row.label,
    expiresAt: row.share.expiresAt.toISOString(),
    createdAt: row.share.createdAt.toISOString(),
  };
}

async function purgeExpired(db: Db | Tx) {
  await db.delete(schema.secretShares).where(lte(schema.secretShares.expiresAt, new Date()));
}

/** Anyone who can read the secret may share it; they could copy it out anyway, and this is logged. */
export async function createShare(
  deps: Deps,
  actor: Actor,
  projectId: string,
  body: CreateShareRequest,
): Promise<ShareLinkCreated> {
  const { db } = deps;
  const { org } = await requireMembership(db, projectId, actor.user.id, { role: 'viewer' });
  if (!resolvePolicy(org.policy).shareLinks) {
    throw forbidden(`${org.name} does not allow one-time share links`, 'share_links_disabled');
  }
  return db.transaction(async (tx) => {
    await purgeExpired(tx);
    const [secret] = await tx
      .select({ label: schema.secrets.label })
      .from(schema.secrets)
      .where(and(eq(schema.secrets.id, body.secretId), eq(schema.secrets.projectId, projectId)))
      .limit(1);
    if (!secret) throw notFound('secret not found');
    // Serialises this person's link creation, so the cap holds under concurrent requests.
    await tx
      .select({ id: schema.users.id })
      .from(schema.users)
      .where(eq(schema.users.id, actor.user.id))
      .for('update');
    const [active] = await tx
      .select({ n: count() })
      .from(schema.secretShares)
      .where(eq(schema.secretShares.createdBy, actor.user.id));
    if ((active?.n ?? 0) >= MAX_ACTIVE_SHARES) {
      throw conflict(`at most ${MAX_ACTIVE_SHARES} active links, revoke one first`, 'share_limit');
    }
    const expiresAt = new Date(Date.now() + body.expiresInHours * HOUR);
    const inserted = await tx
      .insert(schema.secretShares)
      .values({
        id: body.id,
        projectId,
        secretId: body.secretId,
        createdBy: actor.user.id,
        ciphertext: body.ciphertext,
        expiresAt,
      })
      .onConflictDoNothing()
      .returning();
    if (!inserted[0]) throw conflict('share id already exists');
    const [project] = await tx
      .select({ name: schema.projects.name })
      .from(schema.projects)
      .where(eq(schema.projects.id, projectId));
    await audit(tx, actor, {
      action: 'share.create',
      projectId,
      target: `${secret.label} for ${body.expiresInHours}h`,
    });
    return {
      info: toInfo({ share: inserted[0], projectName: project!.name, label: secret.label }),
      url: new URL(`/s/${body.id}`, deps.config.webOrigin).toString(),
    };
  });
}

export async function listMyShares(db: Db | Tx, userId: string): Promise<ShareLinkInfo[]> {
  const rows = await db
    .select(shareColumns)
    .from(schema.secretShares)
    .innerJoin(schema.projects, eq(schema.projects.id, schema.secretShares.projectId))
    .innerJoin(schema.secrets, eq(schema.secrets.id, schema.secretShares.secretId))
    .where(
      and(eq(schema.secretShares.createdBy, userId), gt(schema.secretShares.expiresAt, new Date())),
    )
    .orderBy(desc(schema.secretShares.createdAt));
  return rows.map(toInfo);
}

export async function revokeShare(deps: Deps, actor: Actor, shareId: string): Promise<void> {
  const [removed] = await deps.db
    .delete(schema.secretShares)
    .where(
      and(eq(schema.secretShares.id, shareId), eq(schema.secretShares.createdBy, actor.user.id)),
    )
    .returning({
      projectId: schema.secretShares.projectId,
      secretId: schema.secretShares.secretId,
    });
  if (!removed) throw notFound('link not found');
  const [secret] = await deps.db
    .select({ label: schema.secrets.label })
    .from(schema.secrets)
    .where(eq(schema.secrets.id, removed.secretId));
  await audit(deps.db, actor, {
    action: 'share.revoke',
    projectId: removed.projectId,
    target: secret?.label,
  });
}

/** Public. Says whether a link can still be opened, without using it up. */
export async function shareStatus(db: Db | Tx, shareId: string): Promise<ShareLinkStatus> {
  const [row] = await db
    .select({ expiresAt: schema.secretShares.expiresAt, sharedBy: schema.users.email })
    .from(schema.secretShares)
    .leftJoin(schema.users, eq(schema.users.id, schema.secretShares.createdBy))
    .where(and(eq(schema.secretShares.id, shareId), gt(schema.secretShares.expiresAt, new Date())))
    .limit(1);
  if (!row) throw gone();
  return { expiresAt: row.expiresAt.toISOString(), sharedBy: row.sharedBy };
}

/** Public. Hands over the ciphertext exactly once: the row is deleted in the same statement. */
export async function openShare(db: Db | Tx, shareId: string, ip: string): Promise<string> {
  const [row] = await db
    .delete(schema.secretShares)
    .where(and(eq(schema.secretShares.id, shareId), gt(schema.secretShares.expiresAt, new Date())))
    .returning();
  if (!row) throw gone();
  const [secret] = await db
    .select({ label: schema.secrets.label })
    .from(schema.secrets)
    .where(eq(schema.secrets.id, row.secretId));
  await auditLinkOpen(db, { projectId: row.projectId, target: secret?.label ?? null, ip });
  return row.ciphertext;
}

/** Someone who leaves a project, or is removed, takes their links into it down with them. */
export async function dropSharesOf(db: Db | Tx, userId: string, projectIds: string[]) {
  if (projectIds.length === 0) return;
  await db
    .delete(schema.secretShares)
    .where(
      and(
        eq(schema.secretShares.createdBy, userId),
        inArray(schema.secretShares.projectId, projectIds),
      ),
    );
}
