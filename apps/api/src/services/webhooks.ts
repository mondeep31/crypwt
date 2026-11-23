import type {
  CreateWebhookRequest,
  UpdateWebhookRequest,
  WebhookCreated,
  WebhookInfo,
} from '@crypwt/shared';
import { and, asc, count, eq } from 'drizzle-orm';
import { randomBytes, randomUUID } from 'node:crypto';
import type { Actor, Deps } from '../context';
import type { Tx } from '../db';
import { schema } from '../db';
import { audit } from '../lib/audit';
import { conflict, notFound } from '../lib/http';
import { deliverWebhook } from '../lib/notify';
import { sealServerSide } from '../lib/secrets';
import { assertSafeWebhookUrl } from '../lib/webhook-target';
import { requireOrgRole } from './access';

export const MAX_WEBHOOKS_PER_ORG = 10;

type WebhookRow = typeof schema.orgWebhooks.$inferSelect;

function toWebhookInfo(row: WebhookRow): WebhookInfo {
  return {
    id: row.id,
    url: row.url,
    events: row.events,
    enabled: row.enabled,
    lastStatus: row.lastStatus,
    lastError: row.lastError,
    lastDeliveryAt: row.lastDeliveryAt?.toISOString() ?? null,
    createdAt: row.createdAt.toISOString(),
  };
}

export async function listWebhooks(
  deps: Pick<Deps, 'db'>,
  actor: Actor,
  orgId: string,
): Promise<WebhookInfo[]> {
  await requireOrgRole(deps.db, orgId, actor.user.id, 'owner');
  const rows = await deps.db
    .select()
    .from(schema.orgWebhooks)
    .where(eq(schema.orgWebhooks.orgId, orgId))
    .orderBy(asc(schema.orgWebhooks.createdAt));
  return rows.map(toWebhookInfo);
}

export async function createWebhook(
  deps: Deps,
  actor: Actor,
  orgId: string,
  body: CreateWebhookRequest,
): Promise<WebhookCreated> {
  const { db, config } = deps;
  await requireOrgRole(db, orgId, actor.user.id, 'owner');
  const url = await assertSafeWebhookUrl(body.url, config.webhookAllowPrivate === true);
  const secret = randomBytes(32).toString('base64url');
  const events = [...new Set(body.events)];

  const row = await db.transaction(async (tx) => {
    // Serialise adds per org so the limit holds under concurrent requests.
    await tx
      .select({ id: schema.organizations.id })
      .from(schema.organizations)
      .where(eq(schema.organizations.id, orgId))
      .for('update');
    const [existing] = await tx
      .select({ n: count() })
      .from(schema.orgWebhooks)
      .where(eq(schema.orgWebhooks.orgId, orgId));
    if ((existing?.n ?? 0) >= MAX_WEBHOOKS_PER_ORG) {
      throw conflict(`an organization can have at most ${MAX_WEBHOOKS_PER_ORG} webhooks`);
    }
    const [inserted] = await tx
      .insert(schema.orgWebhooks)
      .values({
        orgId,
        url: url.toString(),
        events,
        secretEnc: sealServerSide(config.encryptionKey, secret),
        createdBy: actor.user.id,
      })
      .returning();
    await audit(tx, actor, { action: 'org.webhook_add', orgId, target: url.host });
    return inserted!;
  });
  return { webhook: toWebhookInfo(row), secret };
}

export async function removeWebhook(
  deps: Pick<Deps, 'db'>,
  actor: Actor,
  orgId: string,
  webhookId: string,
): Promise<void> {
  const { db } = deps;
  await requireOrgRole(db, orgId, actor.user.id, 'owner');
  await db.transaction(async (tx) => {
    const [removed] = await tx
      .delete(schema.orgWebhooks)
      .where(and(eq(schema.orgWebhooks.id, webhookId), eq(schema.orgWebhooks.orgId, orgId)))
      .returning({ url: schema.orgWebhooks.url });
    if (!removed) throw notFound('webhook not found');
    await audit(tx, actor, {
      action: 'org.webhook_remove',
      orgId,
      target: new URL(removed.url).host,
    });
  });
}

/** Locks one webhook of the org for a change. */
async function lockWebhook(tx: Tx, orgId: string, webhookId: string): Promise<WebhookRow> {
  const [hook] = await tx
    .select()
    .from(schema.orgWebhooks)
    .where(and(eq(schema.orgWebhooks.id, webhookId), eq(schema.orgWebhooks.orgId, orgId)))
    .for('update');
  if (!hook) throw notFound('webhook not found');
  return hook;
}

/**
 * Switches a webhook off or on. Off, queued deliveries are dropped when they come due.
 * Switching on checks the address again, so a target that now resolves inside the
 * network cannot come back to life.
 */
export async function updateWebhook(
  deps: Deps,
  actor: Actor,
  orgId: string,
  webhookId: string,
  body: UpdateWebhookRequest,
): Promise<WebhookInfo> {
  const { db, config } = deps;
  await requireOrgRole(db, orgId, actor.user.id, 'owner');
  if (body.enabled) {
    const [current] = await db
      .select({ url: schema.orgWebhooks.url })
      .from(schema.orgWebhooks)
      .where(and(eq(schema.orgWebhooks.id, webhookId), eq(schema.orgWebhooks.orgId, orgId)))
      .limit(1);
    if (!current) throw notFound('webhook not found');
    await assertSafeWebhookUrl(current.url, config.webhookAllowPrivate === true);
  }
  return db.transaction(async (tx) => {
    const hook = await lockWebhook(tx, orgId, webhookId);
    if (hook.enabled === body.enabled) return toWebhookInfo(hook);
    const [updated] = await tx
      .update(schema.orgWebhooks)
      .set({ enabled: body.enabled })
      .where(eq(schema.orgWebhooks.id, hook.id))
      .returning();
    await audit(tx, actor, {
      action: body.enabled ? 'org.webhook_enable' : 'org.webhook_disable',
      orgId,
      target: new URL(hook.url).host,
    });
    return toWebhookInfo(updated!);
  });
}

/** Replaces the signing secret. The new one is returned once; the old one stops at once. */
export async function rotateWebhookSecret(
  deps: Deps,
  actor: Actor,
  orgId: string,
  webhookId: string,
): Promise<WebhookCreated> {
  const { db, config } = deps;
  await requireOrgRole(db, orgId, actor.user.id, 'owner');
  const secret = randomBytes(32).toString('base64url');
  return db.transaction(async (tx) => {
    const hook = await lockWebhook(tx, orgId, webhookId);
    const [updated] = await tx
      .update(schema.orgWebhooks)
      .set({ secretEnc: sealServerSide(config.encryptionKey, secret) })
      .where(eq(schema.orgWebhooks.id, hook.id))
      .returning();
    await audit(tx, actor, {
      action: 'org.webhook_rotate',
      orgId,
      target: new URL(hook.url).host,
    });
    return { webhook: toWebhookInfo(updated!), secret };
  });
}

/** Sends a `webhook.test` event right away and returns the webhook with its new status. */
export async function testWebhook(
  deps: Deps,
  actor: Actor,
  orgId: string,
  webhookId: string,
): Promise<WebhookInfo> {
  const { db } = deps;
  const { org } = await requireOrgRole(db, orgId, actor.user.id, 'owner');
  const [hook] = await db
    .select()
    .from(schema.orgWebhooks)
    .where(and(eq(schema.orgWebhooks.id, webhookId), eq(schema.orgWebhooks.orgId, orgId)))
    .limit(1);
  if (!hook) throw notFound('webhook not found');
  await deliverWebhook(deps, hook, {
    id: randomUUID(),
    event: 'webhook.test',
    org: { id: org.id, name: org.name },
    project: null,
    target: new URL(hook.url).host,
    actor: actor.user.email,
    via: actor.via,
    at: new Date().toISOString(),
  });
  const [updated] = await db
    .select()
    .from(schema.orgWebhooks)
    .where(eq(schema.orgWebhooks.id, webhookId))
    .limit(1);
  if (!updated) throw notFound('webhook not found');
  return toWebhookInfo(updated);
}
