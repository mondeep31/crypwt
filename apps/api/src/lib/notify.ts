import type { WebhookEvent } from '@crypwt/shared';
import { and, eq, inArray, isNull, lte, ne, sql } from 'drizzle-orm';
import { createHmac, randomUUID } from 'node:crypto';
import type { Config } from '../config';
import type { Db, Tx } from '../db';
import { schema } from '../db';
import { HttpError } from './http';
import type { Mailer } from './mailer';
import { openServerSide } from './secrets';
import { outbound, resolveWebhookTarget } from './webhook-target';

/**
 * What a notification says about an audit event. Metadata only: the same fields the audit
 * log holds. Never ciphertext, wrapped keys or values.
 */
export interface NotificationEvent {
  /** Unique per delivery; also sent as `x-crypwt-delivery`. */
  id: string;
  /** The audit action, e.g. `secret.update`. */
  event: string;
  org: { id: string; name: string };
  project: { id: string; name: string } | null;
  /** Secret label, member email, webhook host and similar. */
  target: string | null;
  /** Email of who acted; null for a one-time link being opened. */
  actor: string | null;
  via: string;
  at: string;
}

interface EmailPayload {
  to: string;
  event: NotificationEvent;
}

interface WebhookPayload {
  webhookId: string;
  event: NotificationEvent;
}

export interface NotifyActor {
  id: string | null;
  email: string | null;
  via: string;
}

export interface NotifySource {
  action: string;
  projectId?: string;
  orgId?: string;
  target?: string | null;
}

/**
 * Reads are frequent and say nothing changed, so neither watchers nor webhooks hear about
 * them. The audit log still records every read.
 */
export function isQuietAction(action: string): boolean {
  return /\.read(_|$)|_read$/.test(action.slice(action.indexOf('.')));
}

export function actionGroup(action: string): string {
  const dot = action.indexOf('.');
  return dot === -1 ? action : action.slice(0, dot);
}

/**
 * Queues emails to the project's watchers and posts to matching org webhooks. Runs on the
 * caller's connection or transaction, so nothing is queued for a change that rolls back.
 */
export async function enqueueNotifications(
  db: Db | Tx,
  actor: NotifyActor,
  source: NotifySource,
): Promise<void> {
  if (isQuietAction(source.action)) return;

  let project: { id: string; name: string; orgId: string } | undefined;
  if (source.projectId) {
    [project] = await db
      .select({
        id: schema.projects.id,
        name: schema.projects.name,
        orgId: schema.projects.orgId,
      })
      .from(schema.projects)
      .where(eq(schema.projects.id, source.projectId))
      .limit(1);
  }
  const orgId = source.orgId ?? project?.orgId;
  if (!orgId) return;

  const group = actionGroup(source.action);
  const hooks = (
    await db
      .select({ id: schema.orgWebhooks.id, events: schema.orgWebhooks.events })
      .from(schema.orgWebhooks)
      .where(and(eq(schema.orgWebhooks.orgId, orgId), eq(schema.orgWebhooks.enabled, true)))
  ).filter((hook) => hook.events.includes(group as WebhookEvent));

  const watchers = project ? await watcherEmails(db, project.id, actor.id) : [];
  if (hooks.length === 0 && watchers.length === 0) return;

  const [org] = await db
    .select({ id: schema.organizations.id, name: schema.organizations.name })
    .from(schema.organizations)
    .where(eq(schema.organizations.id, orgId))
    .limit(1);
  if (!org) return;

  const at = new Date().toISOString();
  const event = (id: string): NotificationEvent => ({
    id,
    event: source.action,
    org,
    project: project ? { id: project.id, name: project.name } : null,
    target: source.target ?? null,
    actor: actor.email,
    via: actor.via,
    at,
  });

  const rows: (typeof schema.outbox.$inferInsert)[] = [];
  for (const to of watchers) {
    const id = randomUUID();
    rows.push({ id, kind: 'email', payload: { to, event: event(id) } satisfies EmailPayload });
  }
  for (const hook of hooks) {
    const id = randomUUID();
    rows.push({
      id,
      kind: 'webhook',
      payload: { webhookId: hook.id, event: event(id) } satisfies WebhookPayload,
    });
  }
  await db.insert(schema.outbox).values(rows);
}

/**
 * Watchers other than the actor who can still see the project: a member (keyed or not),
 * or an owner of its org. Disabled accounts get nothing.
 */
async function watcherEmails(
  db: Db | Tx,
  projectId: string,
  actorId: string | null,
): Promise<string[]> {
  const w = schema.projectWatches;
  const rows = await db
    .select({ email: schema.users.email })
    .from(w)
    .innerJoin(schema.users, eq(schema.users.id, w.userId))
    .innerJoin(schema.projects, eq(schema.projects.id, w.projectId))
    .where(
      and(
        eq(w.projectId, projectId),
        actorId ? ne(w.userId, actorId) : undefined,
        isNull(schema.users.disabledAt),
        sql`(exists (select 1 from ${schema.projectMembers} pm where pm.project_id = ${w.projectId} and pm.user_id = ${w.userId})
          or exists (select 1 from ${schema.orgMembers} om where om.org_id = ${schema.projects.orgId} and om.user_id = ${w.userId} and om.role = 'owner'))`,
      ),
    );
  return rows.map((r) => r.email);
}

// --- delivery ------------------------------------------------------------------

export interface NotifyDeps {
  db: Db;
  config: Config;
  mailer: Mailer;
}

export const MAX_ATTEMPTS = 6;
const BATCH = 50;
/** A claimed row is hidden from other workers this long, in case this one dies mid-delivery. */
const LEASE_MS = 5 * 60_000;
const WEBHOOK_TIMEOUT_MS = 10_000;

/** Wait before the next try after `attempts` failures: 30 s, 2 min, 8 min, 32 min, ~2 h. */
export function backoffMs(attempts: number): number {
  return 30_000 * 4 ** (attempts - 1);
}

export interface OutboxRun {
  delivered: number;
  retrying: number;
  dropped: number;
}

/** Delivers due outbox rows once. Started on an interval by the server; tests call it directly. */
export async function processOutbox(deps: NotifyDeps, now = new Date()): Promise<OutboxRun> {
  const { db } = deps;
  const due = db
    .select({ id: schema.outbox.id })
    .from(schema.outbox)
    .where(lte(schema.outbox.nextAttemptAt, now))
    .orderBy(schema.outbox.nextAttemptAt)
    .limit(BATCH)
    .for('update', { skipLocked: true });
  const rows = await db
    .update(schema.outbox)
    .set({ nextAttemptAt: new Date(now.getTime() + LEASE_MS) })
    .where(inArray(schema.outbox.id, due))
    .returning();

  const run: OutboxRun = { delivered: 0, retrying: 0, dropped: 0 };
  await Promise.all(
    rows.map(async (row) => {
      let outcome: 'delivered' | 'failed' | 'drop';
      try {
        outcome =
          row.kind === 'email'
            ? await deliverEmail(deps, row.payload as unknown as EmailPayload)
            : await deliverQueuedWebhook(deps, row.payload as unknown as WebhookPayload);
      } catch (error) {
        console.error(
          'notification delivery failed:',
          error instanceof Error ? error.message : error,
        );
        outcome = 'failed';
      }
      const attempts = row.attempts + 1;
      if (outcome === 'failed' && attempts < MAX_ATTEMPTS) {
        await db
          .update(schema.outbox)
          .set({ attempts, nextAttemptAt: new Date(now.getTime() + backoffMs(attempts)) })
          .where(eq(schema.outbox.id, row.id));
        run.retrying++;
        return;
      }
      await db.delete(schema.outbox).where(eq(schema.outbox.id, row.id));
      if (outcome === 'delivered') run.delivered++;
      else run.dropped++;
    }),
  );
  return run;
}

async function deliverEmail(
  deps: NotifyDeps,
  payload: EmailPayload,
): Promise<'delivered' | 'failed' | 'drop'> {
  const { subject, text } = composeEmail(payload.event, deps.config.webOrigin);
  if (await deps.mailer.sendNotification(payload.to, subject, text)) return 'delivered';
  // Without SMTP there is nobody to retry against.
  return deps.config.smtpUrl ? 'failed' : 'drop';
}

export function composeEmail(
  event: NotificationEvent,
  webOrigin: string,
): { subject: string; text: string } {
  const where = event.project ? event.project.name : event.org.name;
  const what = event.target ? `${event.event} ${event.target}` : event.event;
  const who = event.actor ?? 'Someone with a one-time link';
  const lines = [
    `${who} did ${what}`,
    '',
    `Project: ${event.project?.name ?? '-'}`,
    `Organization: ${event.org.name}`,
    `Channel: ${event.via}`,
    `Time: ${event.at}`,
    '',
    'You get this because you watch the project. To stop, unwatch it in the dashboard',
    `(${webOrigin}/settings) or run \`crypwt unwatch\`.`,
    '',
  ];
  return { subject: `[crypwt] ${where}: ${what}`, text: lines.join('\n') };
}

async function deliverQueuedWebhook(
  deps: NotifyDeps,
  payload: WebhookPayload,
): Promise<'delivered' | 'failed' | 'drop'> {
  const [hook] = await deps.db
    .select()
    .from(schema.orgWebhooks)
    .where(eq(schema.orgWebhooks.id, payload.webhookId))
    .limit(1);
  // Removed or switched off since the event was queued.
  if (!hook || !hook.enabled) return 'drop';
  const result = await deliverWebhook(deps, hook, payload.event);
  return result.ok ? 'delivered' : 'failed';
}

export interface DeliveryResult {
  ok: boolean;
  status: number | null;
  error: string | null;
}

export function signWebhook(secret: string, timestamp: number, body: string): string {
  const mac = createHmac('sha256', secret).update(`${timestamp}.${body}`).digest('hex');
  return `t=${timestamp},v1=${mac}`;
}

/** Posts one event to one webhook and records the outcome on the webhook. */
export async function deliverWebhook(
  deps: Pick<NotifyDeps, 'db' | 'config'>,
  hook: typeof schema.orgWebhooks.$inferSelect,
  event: NotificationEvent,
): Promise<DeliveryResult> {
  const body = JSON.stringify(event);
  let status: number | null = null;
  let error: string | null = null;
  try {
    // Checked again here: the name may resolve somewhere else than when it was added.
    // The request then connects to the address that passed, not to a fresh DNS answer.
    const target = await resolveWebhookTarget(hook.url, deps.config.webhookAllowPrivate === true);
    const secret = openServerSide(deps.config.encryptionKey, hook.secretEnc);
    const response = await outbound.fetch(
      hook.url,
      {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'user-agent': 'crypwt-webhook',
          'x-crypwt-event': event.event,
          'x-crypwt-delivery': event.id,
          'x-crypwt-signature': signWebhook(secret, Math.floor(Date.now() / 1000), body),
        },
        body,
        redirect: 'manual',
        signal: AbortSignal.timeout(WEBHOOK_TIMEOUT_MS),
      },
      target.address,
    );
    status = response.status;
    if (status >= 300 && status < 400) error = `redirect (HTTP ${status}) not followed`;
    else if (status < 200 || status >= 300) error = `HTTP ${status}`;
  } catch (e) {
    if (e instanceof HttpError) error = e.message;
    else if (e instanceof Error && e.name === 'TimeoutError') error = 'timed out after 10 s';
    else error = e instanceof Error ? e.message : 'delivery failed';
  }
  if (error) error = error.slice(0, 300);
  await deps.db
    .update(schema.orgWebhooks)
    .set({ lastStatus: status, lastError: error, lastDeliveryAt: new Date() })
    .where(eq(schema.orgWebhooks.id, hook.id));
  return { ok: error === null, status, error };
}
