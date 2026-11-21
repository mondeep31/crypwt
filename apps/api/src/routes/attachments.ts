import {
  addAttachmentRequest,
  MAX_ATTACHMENT_BYTES_PER_PROJECT,
  MAX_ATTACHMENTS_PER_SECRET,
  type AttachmentInfo,
  type AttachmentWithValue,
} from '@crypwt/shared';
import { and, asc, count, eq, sum } from 'drizzle-orm';
import { Hono } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import type { AppEnv, Deps } from '../context';
import type { Db, Tx } from '../db';
import { schema } from '../db';
import { audit } from '../lib/audit';
import { badRequest, conflict, HttpError, idParam, notFound, parseBody } from '../lib/http';
import { requireSession } from '../lib/sessions';
import { lockProject, requireMembership } from '../services/access';

/** A 5 MiB file grows to about 6.7 MB as a base64url envelope, plus JSON framing. */
export const ATTACHMENT_BODY_LIMIT = 8 * 1024 * 1024;

/** Nonce (24 bytes) and tag (16 bytes) of an XChaCha20-Poly1305 envelope. */
const ENVELOPE_OVERHEAD = 40;

/** Length of `v1.<base64url>` for a plaintext of `size` bytes. */
function envelopeLength(size: number): number {
  return 3 + Math.ceil(((size + ENVELOPE_OVERHEAD) * 4) / 3);
}

const columns = {
  id: schema.secretAttachments.id,
  secretId: schema.secretAttachments.secretId,
  size: schema.secretAttachments.size,
  wrappedKey: schema.secretAttachments.wrappedKey,
  keyVersion: schema.secretAttachments.keyVersion,
  meta: schema.secretAttachments.meta,
  createdByEmail: schema.users.email,
  createdAt: schema.secretAttachments.createdAt,
};

type InfoRow = {
  id: string;
  secretId: string;
  size: number;
  wrappedKey: string;
  keyVersion: number;
  meta: string;
  createdByEmail: string | null;
  createdAt: Date;
};

function toInfo(row: InfoRow): AttachmentInfo {
  // Explicit fields: rows may carry more (e.g. the ciphertext) than an info response should.
  return {
    id: row.id,
    secretId: row.secretId,
    size: row.size,
    wrappedKey: row.wrappedKey,
    keyVersion: row.keyVersion,
    meta: row.meta,
    createdByEmail: row.createdByEmail,
    createdAt: row.createdAt.toISOString(),
  };
}

/**
 * Files attached to a secret. The server only ever holds ciphertext: the bytes and the
 * name/type are encrypted under a per-file data key, which is wrapped under the project key.
 */
export function attachmentRoutes(deps: Deps) {
  const { db } = deps;
  const app = new Hono<AppEnv>();
  app.use('*', requireSession(deps));

  async function findSecret(tx: Db | Tx, projectId: string, secretId: string) {
    const [secret] = await tx
      .select({ id: schema.secrets.id, label: schema.secrets.label })
      .from(schema.secrets)
      .where(and(eq(schema.secrets.id, secretId), eq(schema.secrets.projectId, projectId)))
      .limit(1);
    if (!secret) throw notFound('secret not found');
    return secret;
  }

  app.get('/', async (c) => {
    const auth = c.get('auth');
    const projectId = idParam(c, 'projectId');
    await requireMembership(db, projectId, auth.user.id, { role: 'viewer' });
    const secret = await findSecret(db, projectId, idParam(c, 'secretId'));
    const rows = await db
      .select(columns)
      .from(schema.secretAttachments)
      .leftJoin(schema.users, eq(schema.users.id, schema.secretAttachments.createdBy))
      .where(eq(schema.secretAttachments.secretId, secret.id))
      .orderBy(asc(schema.secretAttachments.createdAt));
    return c.json({ attachments: rows.map(toInfo) });
  });

  app.get('/:attachmentId', async (c) => {
    const auth = c.get('auth');
    const projectId = idParam(c, 'projectId');
    await requireMembership(db, projectId, auth.user.id, { role: 'viewer' });
    const secret = await findSecret(db, projectId, idParam(c, 'secretId'));
    const [row] = await db
      .select({ ...columns, ciphertext: schema.secretAttachments.ciphertext })
      .from(schema.secretAttachments)
      .leftJoin(schema.users, eq(schema.users.id, schema.secretAttachments.createdBy))
      .where(
        and(
          eq(schema.secretAttachments.id, idParam(c, 'attachmentId')),
          eq(schema.secretAttachments.secretId, secret.id),
        ),
      )
      .limit(1);
    if (!row) throw notFound('attachment not found');
    await audit(db, auth, { action: 'attachment.read', projectId, target: secret.label });
    const body: AttachmentWithValue = { ...toInfo(row), ciphertext: row.ciphertext };
    return c.json(body);
  });

  app.post(
    '/',
    bodyLimit({
      maxSize: ATTACHMENT_BODY_LIMIT,
      onError: () => {
        throw new HttpError(413, 'payload_too_large', 'request body too large');
      },
    }),
    async (c) => {
      const auth = c.get('auth');
      const projectId = idParam(c, 'projectId');
      const secretId = idParam(c, 'secretId');
      const body = await parseBody(c, addAttachmentRequest);
      if (body.ciphertext.length !== envelopeLength(body.size)) {
        throw badRequest('ciphertext does not match the stated size', 'validation_error');
      }

      const info = await db.transaction(async (tx) => {
        await requireMembership(tx, projectId, auth.user.id, { role: 'editor' });
        // Shared lock: a rotation takes it exclusively, so no file lands under the old key.
        const project = await lockProject(tx, projectId, 'share');
        if (project.keyVersion !== body.keyVersion) {
          throw conflict('project key has been rotated, reload and retry', 'stale_key_version');
        }
        // Lock the secret row so concurrent uploads to it are counted one after another.
        const [secret] = await tx
          .select({ id: schema.secrets.id, label: schema.secrets.label })
          .from(schema.secrets)
          .where(and(eq(schema.secrets.id, secretId), eq(schema.secrets.projectId, projectId)))
          .for('update');
        if (!secret) throw notFound('secret not found');

        const [perSecret] = await tx
          .select({ n: count() })
          .from(schema.secretAttachments)
          .where(eq(schema.secretAttachments.secretId, secretId));
        if ((perSecret?.n ?? 0) >= MAX_ATTACHMENTS_PER_SECRET) {
          throw conflict(
            `a secret can have at most ${MAX_ATTACHMENTS_PER_SECRET} attachments`,
            'attachment_limit',
          );
        }
        const [perProject] = await tx
          .select({ bytes: sum(schema.secretAttachments.size) })
          .from(schema.secretAttachments)
          .where(eq(schema.secretAttachments.projectId, projectId));
        if (Number(perProject?.bytes ?? 0) + body.size > MAX_ATTACHMENT_BYTES_PER_PROJECT) {
          throw new HttpError(
            413,
            'attachment_quota',
            `attachments in a project can total at most ${MAX_ATTACHMENT_BYTES_PER_PROJECT / 1024 / 1024} MiB`,
          );
        }

        const [inserted] = await tx
          .insert(schema.secretAttachments)
          .values({
            id: body.id,
            secretId,
            projectId,
            wrappedKey: body.wrappedKey,
            keyVersion: body.keyVersion,
            meta: body.meta,
            ciphertext: body.ciphertext,
            size: body.size,
            createdBy: auth.user.id,
          })
          .onConflictDoNothing()
          .returning();
        if (!inserted) throw conflict('attachment id already exists');
        await audit(tx, auth, { action: 'attachment.add', projectId, target: secret.label });
        return toInfo({ ...inserted, createdByEmail: auth.user.email });
      });
      return c.json(info, 201);
    },
  );

  app.delete('/:attachmentId', async (c) => {
    const auth = c.get('auth');
    const projectId = idParam(c, 'projectId');
    await requireMembership(db, projectId, auth.user.id, { role: 'editor' });
    const secret = await findSecret(db, projectId, idParam(c, 'secretId'));
    const [removed] = await db
      .delete(schema.secretAttachments)
      .where(
        and(
          eq(schema.secretAttachments.id, idParam(c, 'attachmentId')),
          eq(schema.secretAttachments.secretId, secret.id),
        ),
      )
      .returning({ id: schema.secretAttachments.id });
    if (!removed) throw notFound('attachment not found');
    await audit(db, auth, { action: 'attachment.delete', projectId, target: secret.label });
    return c.body(null, 204);
  });

  return app;
}
