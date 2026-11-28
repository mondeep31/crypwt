import { resolvePolicy } from '@crypwt/shared';
import type {
  CreateShareRequest,
  ShareLinkCreated,
  ShareLinkInfo,
  ShareLinkStatus,
} from '@crypwt/shared';
import { createHash, timingSafeEqual } from 'node:crypto';
import { and, count, desc, eq, gt, inArray, lte, sql } from 'drizzle-orm';
import type { Actor, Deps } from '../context';
import type { Db, Tx } from '../db';
import { schema } from '../db';
import { audit, auditLinkOpen } from '../lib/audit';
import { badRequest, conflict, forbidden, HttpError, notFound } from '../lib/http';
import { requireMembership } from './access';

/** Active links per person; plenty for real use, and a cap on stored ciphertext. */
export const MAX_ACTIVE_SHARES = 50;
const HOUR = 60 * 60_000;
/** Wrong passcodes before a v2 link is destroyed. */
export const MAX_PASSCODE_ATTEMPTS = 5;

/** A used, revoked or expired link: the same answer for each, so nothing more is revealed. */
const gone = () =>
  new HttpError(410, 'share_gone', 'this link has already been used or has expired');

type ShareRow = typeof schema.secretShares.$inferSelect;

/** Labels per link: the single secret of a v1 link, or the items of a v2 one. */
async function labelsFor(db: Db | Tx, shares: ShareRow[]): Promise<Map<string, string[]>> {
  const labels = new Map<string, string[]>(shares.map((s) => [s.id, []]));
  const v1 = shares.filter((s) => s.secretId).map((s) => s.secretId!);
  const v2 = shares.filter((s) => !s.secretId).map((s) => s.id);
  if (v1.length) {
    const rows = await db
      .select({ id: schema.secrets.id, label: schema.secrets.label })
      .from(schema.secrets)
      .where(inArray(schema.secrets.id, v1));
    const byId = new Map(rows.map((r) => [r.id, r.label]));
    for (const s of shares) if (s.secretId) labels.get(s.id)!.push(byId.get(s.secretId) ?? '?');
  }
  if (v2.length) {
    const rows = await db
      .select({ shareId: schema.secretShareItems.shareId, label: schema.secrets.label })
      .from(schema.secretShareItems)
      .innerJoin(schema.secrets, eq(schema.secrets.id, schema.secretShareItems.secretId))
      .where(inArray(schema.secretShareItems.shareId, v2));
    for (const r of rows) labels.get(r.shareId)!.push(r.label);
  }
  return labels;
}

/** Labels shown for a link: a single one, or the first few and a count. */
function summarise(labels: string[]): string {
  if (labels.length <= 3) return labels.join(', ');
  return `${labels.slice(0, 3).join(', ')} +${labels.length - 3} more`;
}

function toInfo(share: ShareRow, projectName: string, labels: string[]): ShareLinkInfo {
  return {
    id: share.id,
    projectId: share.projectId,
    projectName,
    secretId: share.secretId ?? '',
    label: summarise(labels),
    itemCount: Math.max(labels.length, 1),
    passcode: share.version === 2,
    expiresAt: share.expiresAt.toISOString(),
    createdAt: share.createdAt.toISOString(),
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
  const secretIds = body.secretIds ?? [body.secretId!];
  if (new Set(secretIds).size !== secretIds.length) throw badRequest('a secret is listed twice');
  return db.transaction(async (tx) => {
    await purgeExpired(tx);
    const found = await tx
      .select({ id: schema.secrets.id, label: schema.secrets.label })
      .from(schema.secrets)
      .where(and(inArray(schema.secrets.id, secretIds), eq(schema.secrets.projectId, projectId)));
    if (found.length !== secretIds.length) throw notFound('secret not found');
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
    const v2 = Boolean(body.secretIds);
    const inserted = await tx
      .insert(schema.secretShares)
      .values({
        id: body.id,
        projectId,
        secretId: v2 ? null : body.secretId!,
        createdBy: actor.user.id,
        ciphertext: body.ciphertext,
        version: body.verifierHash ? 2 : 1,
        verifierHash: body.verifierHash ?? null,
        expiresAt,
      })
      .onConflictDoNothing()
      .returning();
    if (!inserted[0]) throw conflict('share id already exists');
    if (v2) {
      await tx
        .insert(schema.secretShareItems)
        .values(secretIds.map((secretId) => ({ shareId: body.id, secretId })));
    }
    const [project] = await tx
      .select({ name: schema.projects.name })
      .from(schema.projects)
      .where(eq(schema.projects.id, projectId));
    const labels = secretIds.map((id) => found.find((f) => f.id === id)!.label);
    await audit(tx, actor, {
      action: 'share.create',
      projectId,
      target: `${summarise(labels)} for ${body.expiresInHours}h${body.verifierHash ? ', passcode' : ''}`,
    });
    return {
      info: toInfo(inserted[0], project!.name, labels),
      url: new URL(`/s/${body.id}`, deps.config.webOrigin).toString(),
    };
  });
}

export async function listMyShares(db: Db | Tx, userId: string): Promise<ShareLinkInfo[]> {
  const rows = await db
    .select({ share: schema.secretShares, projectName: schema.projects.name })
    .from(schema.secretShares)
    .innerJoin(schema.projects, eq(schema.projects.id, schema.secretShares.projectId))
    .where(
      and(eq(schema.secretShares.createdBy, userId), gt(schema.secretShares.expiresAt, new Date())),
    )
    .orderBy(desc(schema.secretShares.createdAt));
  const labels = await labelsFor(
    db,
    rows.map((r) => r.share),
  );
  return rows.map((r) => toInfo(r.share, r.projectName, labels.get(r.share.id) ?? []));
}

export async function revokeShare(deps: Deps, actor: Actor, shareId: string): Promise<void> {
  const [share] = await deps.db
    .select()
    .from(schema.secretShares)
    .where(
      and(eq(schema.secretShares.id, shareId), eq(schema.secretShares.createdBy, actor.user.id)),
    );
  if (!share) throw notFound('link not found');
  const labels = (await labelsFor(deps.db, [share])).get(share.id) ?? [];
  const [removed] = await deps.db
    .delete(schema.secretShares)
    .where(eq(schema.secretShares.id, shareId))
    .returning({ id: schema.secretShares.id });
  if (!removed) throw notFound('link not found');
  await audit(deps.db, actor, {
    action: 'share.revoke',
    projectId: share.projectId,
    target: summarise(labels),
  });
}

/** Public. Says whether a link can still be opened, without using it up. */
export async function shareStatus(db: Db | Tx, shareId: string): Promise<ShareLinkStatus> {
  const [row] = await db
    .select({
      expiresAt: schema.secretShares.expiresAt,
      version: schema.secretShares.version,
      sharedBy: schema.users.email,
      items: sql<number>`(select count(*) from ${schema.secretShareItems} where ${schema.secretShareItems.shareId} = ${schema.secretShares.id})`,
    })
    .from(schema.secretShares)
    .leftJoin(schema.users, eq(schema.users.id, schema.secretShares.createdBy))
    .where(and(eq(schema.secretShares.id, shareId), gt(schema.secretShares.expiresAt, new Date())))
    .limit(1);
  if (!row) throw gone();
  return {
    expiresAt: row.expiresAt.toISOString(),
    sharedBy: row.sharedBy,
    needsPasscode: row.version === 2,
    itemCount: Math.max(Number(row.items), 1),
  };
}

function verifierMatches(verifier: string, storedHash: string): boolean {
  const given = createHash('sha256').update(Buffer.from(verifier, 'base64url')).digest();
  const stored = Buffer.from(storedHash, 'base64url');
  return stored.length === given.length && timingSafeEqual(given, stored);
}

/**
 * Public. Hands over the ciphertext exactly once: the row is deleted in the same transaction.
 * A passcode-protected link first needs the right verifier; wrong ones are counted, and the
 * link is destroyed after {@link MAX_PASSCODE_ATTEMPTS}.
 */
export async function openShare(
  db: Db,
  shareId: string,
  ip: string,
  verifier?: string,
): Promise<string> {
  const result = await db.transaction(async (tx) => {
    const [row] = await tx
      .select()
      .from(schema.secretShares)
      .where(
        and(eq(schema.secretShares.id, shareId), gt(schema.secretShares.expiresAt, new Date())),
      )
      .for('update');
    if (!row) throw gone();
    if (row.version === 2) {
      if (!verifier) {
        throw new HttpError(401, 'passcode_required', 'this link needs its passcode');
      }
      if (!verifierMatches(verifier, row.verifierHash ?? '')) {
        const attempts = row.failedAttempts + 1;
        const left = MAX_PASSCODE_ATTEMPTS - attempts;
        if (left <= 0) {
          await tx.delete(schema.secretShares).where(eq(schema.secretShares.id, shareId));
        } else {
          await tx
            .update(schema.secretShares)
            .set({ failedAttempts: attempts })
            .where(eq(schema.secretShares.id, shareId));
        }
        return { wrong: true as const, left, projectId: row.projectId };
      }
    }
    const labels = (await labelsFor(tx, [row])).get(row.id) ?? [];
    await tx.delete(schema.secretShares).where(eq(schema.secretShares.id, shareId));
    await auditLinkOpen(tx, { projectId: row.projectId, target: summarise(labels) || null, ip });
    return { wrong: false as const, ciphertext: row.ciphertext };
  });
  // Thrown outside the transaction, so the attempt count is kept.
  if (result.wrong) {
    if (result.left <= 0) throw gone();
    throw new HttpError(
      401,
      'bad_passcode',
      `wrong passcode, ${result.left} attempt${result.left === 1 ? '' : 's'} left`,
    );
  }
  return result.ciphertext;
}

/** Deleting a secret takes down every link that carries something from it. */
export async function dropSharesOfSecret(db: Db | Tx, secretId: string) {
  const ids = db
    .select({ id: schema.secretShareItems.shareId })
    .from(schema.secretShareItems)
    .where(eq(schema.secretShareItems.secretId, secretId));
  await db.delete(schema.secretShares).where(inArray(schema.secretShares.id, ids));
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
