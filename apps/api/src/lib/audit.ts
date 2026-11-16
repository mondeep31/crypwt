import type { Actor } from '../context';
import type { Db, Tx } from '../db';
import { schema } from '../db';

export interface AuditEvent {
  action: string;
  projectId?: string;
  target?: string;
}

/** Never pass secret material here. Targets are labels, emails and ids only. */
export async function audit(db: Db | Tx, actor: Actor, event: AuditEvent): Promise<void> {
  await db.insert(schema.auditLog).values({
    actorId: actor.user.id,
    via: actor.via,
    action: event.action,
    projectId: event.projectId ?? null,
    target: event.target ?? null,
    ip: actor.ip,
  });
}
