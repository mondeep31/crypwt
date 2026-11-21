import { sql } from 'drizzle-orm';
import type { Actor } from '../context';
import type { Db, Tx } from '../db';
import { schema } from '../db';
import { enqueueNotifications } from './notify';

export interface AuditEvent {
  action: string;
  projectId?: string;
  /** Defaults to the project's org, so org owners see project events in the org log. */
  orgId?: string;
  target?: string;
}

/** Never pass secret material here. Targets are labels, emails and ids only. */
export async function audit(db: Db | Tx, actor: Actor, event: AuditEvent): Promise<void> {
  const orgId =
    event.orgId ??
    (event.projectId
      ? sql`(select ${schema.projects.orgId} from ${schema.projects} where ${schema.projects.id} = ${event.projectId})`
      : null);
  await db.insert(schema.auditLog).values({
    actorId: actor.user.id,
    actorEmail: actor.user.email,
    via: actor.via,
    action: event.action,
    projectId: event.projectId ?? null,
    projectName: event.projectId
      ? sql`(select ${schema.projects.name} from ${schema.projects} where ${schema.projects.id} = ${event.projectId})`
      : null,
    orgId,
    target: event.target ?? null,
    ip: actor.ip,
  });
  await enqueueNotifications(
    db,
    { id: actor.user.id, email: actor.user.email, via: actor.via },
    event,
  );
}

/**
 * A one-time link was opened. Whoever opened it has no account here, so the entry has no
 * actor; the channel is `link`.
 */
export async function auditLinkOpen(
  db: Db | Tx,
  event: { projectId: string; target: string | null; ip: string },
): Promise<void> {
  await db.insert(schema.auditLog).values({
    actorId: null,
    via: 'link',
    action: 'share.open',
    projectId: event.projectId,
    projectName: sql`(select ${schema.projects.name} from ${schema.projects} where ${schema.projects.id} = ${event.projectId})`,
    orgId: sql`(select ${schema.projects.orgId} from ${schema.projects} where ${schema.projects.id} = ${event.projectId})`,
    target: event.target,
    ip: event.ip,
  });
  await enqueueNotifications(
    db,
    { id: null, email: null, via: 'link' },
    { action: 'share.open', projectId: event.projectId, target: event.target },
  );
}
