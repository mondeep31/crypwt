import { sql } from 'drizzle-orm';
import type { Actor } from '../context';
import type { Db, Tx } from '../db';
import { schema } from '../db';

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
}
