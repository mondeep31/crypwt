import {
  createSecretRequest,
  updateSecretRequest,
  type SecretMeta,
  type SecretVersionMeta,
  type SecretWithValue,
} from '@crypwt/shared';
import { and, desc, eq, sql } from 'drizzle-orm';
import { Hono } from 'hono';
import type { AppEnv, Deps } from '../context';
import type { Db, Tx } from '../db';
import { schema } from '../db';
import { audit } from '../lib/audit';
import { badRequest, conflict, idParam, notFound, parseBody } from '../lib/http';
import { requireSession } from '../lib/sessions';
import { lockProject, requireMembership } from '../services/access';
import { dropSharesOfSecret } from '../services/shares';

type SecretRow = typeof schema.secrets.$inferSelect;

export function toSecretMeta(row: SecretRow): SecretMeta {
  return {
    id: row.id,
    projectId: row.projectId,
    label: row.label,
    type: row.type,
    version: row.currentVersion,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
  };
}

/** Whether the user starred the secret. Qualified by hand, like the attachment count below. */
const starredBy = (userId: string) =>
  sql<boolean>`exists (select 1 from ${schema.favorites} where ${schema.favorites.secretId} = ${schema.secrets}."id" and ${schema.favorites.userId} = ${userId})`;

/** Without a user, `favorite` is left out (e.g. for agents, which have no stars). */
export async function listSecretMeta(
  db: Db | Tx,
  projectId: string,
  userId?: string,
): Promise<SecretMeta[]> {
  const rows = await db
    .select({
      secret: schema.secrets,
      // Qualified by hand: inside a subquery drizzle would leave the outer column bare.
      attachmentCount: sql<number>`(select count(*)::int from ${schema.secretAttachments} where ${schema.secretAttachments.secretId} = ${schema.secrets}."id")`,
      favorite: userId ? starredBy(userId) : sql<boolean>`false`,
    })
    .from(schema.secrets)
    .where(eq(schema.secrets.projectId, projectId))
    .orderBy(schema.secrets.label);
  return rows.map((row) => ({
    ...toSecretMeta(row.secret),
    ...(userId ? { favorite: Boolean(row.favorite) } : {}),
    attachmentCount: Number(row.attachmentCount),
  }));
}

function isUniqueViolation(error: unknown): boolean {
  for (let e: unknown = error; e && typeof e === 'object'; e = (e as { cause?: unknown }).cause) {
    if ((e as { code?: string }).code === '23505') return true;
  }
  return false;
}

const labelTaken = () =>
  conflict('a secret with this label already exists in the project', 'label_taken');

export function secretRoutes(deps: Deps) {
  const { db } = deps;
  const app = new Hono<AppEnv>();
  app.use('*', requireSession(deps));

  async function findSecret(projectId: string, secretId: string): Promise<SecretRow> {
    const [row] = await db
      .select()
      .from(schema.secrets)
      .where(and(eq(schema.secrets.id, secretId), eq(schema.secrets.projectId, projectId)))
      .limit(1);
    if (!row) throw notFound('secret not found');
    return row;
  }

  app.get('/', async (c) => {
    const auth = c.get('auth');
    const projectId = idParam(c, 'projectId');
    const withValues = c.req.query('values') === '1';
    const type = c.req.query('type');

    if (!withValues) {
      await requireMembership(db, projectId, auth.user.id, { role: 'viewer', allowPending: true });
      return c.json({ secrets: await listSecretMeta(db, projectId, auth.user.id) });
    }

    const { project } = await requireMembership(db, projectId, auth.user.id, { role: 'viewer' });
    const rows = await db
      .select({
        secret: schema.secrets,
        ciphertext: schema.secretVersions.ciphertext,
        favorite: starredBy(auth.user.id),
      })
      .from(schema.secrets)
      .innerJoin(
        schema.secretVersions,
        and(
          eq(schema.secretVersions.secretId, schema.secrets.id),
          eq(schema.secretVersions.version, schema.secrets.currentVersion),
        ),
      )
      .where(
        type
          ? and(eq(schema.secrets.projectId, projectId), eq(schema.secrets.type, type))
          : eq(schema.secrets.projectId, projectId),
      )
      .orderBy(schema.secrets.label);
    const secrets: SecretWithValue[] = rows.map(({ secret, ciphertext, favorite }) => ({
      ...toSecretMeta(secret),
      favorite: Boolean(favorite),
      ciphertext,
      keyVersion: project.keyVersion,
    }));
    await audit(db, auth, {
      action: 'secret.read_many',
      projectId,
      target: `${secrets.length} secrets`,
    });
    return c.json({ secrets });
  });

  app.post('/', async (c) => {
    const auth = c.get('auth');
    const projectId = idParam(c, 'projectId');
    const body = await parseBody(c, createSecretRequest);

    const row = await db.transaction(async (tx) => {
      await requireMembership(tx, projectId, auth.user.id, { role: 'editor' });
      const project = await lockProject(tx, projectId, 'share');
      if (project.keyVersion !== body.keyVersion) {
        throw conflict('project key has been rotated, reload and retry', 'stale_key_version');
      }
      const [taken] = await tx
        .select({ id: schema.secrets.id })
        .from(schema.secrets)
        .where(and(eq(schema.secrets.projectId, projectId), eq(schema.secrets.label, body.label)))
        .limit(1);
      if (taken) throw labelTaken();

      const inserted = await tx
        .insert(schema.secrets)
        .values({
          id: body.id,
          projectId,
          label: body.label,
          type: body.type,
          createdBy: auth.user.id,
        })
        .onConflictDoNothing()
        .returning();
      if (!inserted[0]) throw conflict('secret id or label already exists');
      await tx.insert(schema.secretVersions).values({
        secretId: body.id,
        version: 1,
        ciphertext: body.ciphertext,
        createdBy: auth.user.id,
      });
      await audit(tx, auth, { action: 'secret.create', projectId, target: body.label });
      return inserted[0];
    });
    return c.json(toSecretMeta(row), 201);
  });

  app.get('/:secretId', async (c) => {
    const auth = c.get('auth');
    const projectId = idParam(c, 'projectId');
    const { project } = await requireMembership(db, projectId, auth.user.id, { role: 'viewer' });
    const secret = await findSecret(projectId, idParam(c, 'secretId'));

    const versionParam = c.req.query('version');
    const version = versionParam === undefined ? secret.currentVersion : Number(versionParam);
    if (!Number.isInteger(version) || version < 1) throw badRequest('invalid version');

    const [stored] = await db
      .select({ ciphertext: schema.secretVersions.ciphertext })
      .from(schema.secretVersions)
      .where(
        and(
          eq(schema.secretVersions.secretId, secret.id),
          eq(schema.secretVersions.version, version),
        ),
      )
      .limit(1);
    if (!stored) throw notFound('version not found');

    await audit(db, auth, {
      action: 'secret.read',
      projectId,
      target: `${secret.label} v${version}`,
    });
    const body: SecretWithValue = {
      ...toSecretMeta(secret),
      version,
      ciphertext: stored.ciphertext,
      keyVersion: project.keyVersion,
    };
    return c.json(body);
  });

  app.patch('/:secretId', async (c) => {
    const auth = c.get('auth');
    const projectId = idParam(c, 'projectId');
    const secretId = idParam(c, 'secretId');
    const body = await parseBody(c, updateSecretRequest);

    try {
      const row = await db.transaction(async (tx) => {
        await requireMembership(tx, projectId, auth.user.id, { role: 'editor' });
        const project = await lockProject(tx, projectId, 'share');
        const [secret] = await tx
          .select()
          .from(schema.secrets)
          .where(and(eq(schema.secrets.id, secretId), eq(schema.secrets.projectId, projectId)))
          .for('update');
        if (!secret) throw notFound('secret not found');

        if (body.value) {
          if (project.keyVersion !== body.value.keyVersion) {
            throw conflict('project key has been rotated, reload and retry', 'stale_key_version');
          }
          // The version is bound into the ciphertext, so the client states it and the server checks it.
          if (body.value.version !== secret.currentVersion + 1) {
            throw conflict(
              'secret was changed by someone else, reload and retry',
              'version_conflict',
            );
          }
          await tx.insert(schema.secretVersions).values({
            secretId,
            version: body.value.version,
            ciphertext: body.value.ciphertext,
            createdBy: auth.user.id,
          });
        }
        const [updated] = await tx
          .update(schema.secrets)
          .set({
            label: body.label ?? secret.label,
            type: body.type ?? secret.type,
            currentVersion: body.value?.version ?? secret.currentVersion,
            updatedAt: new Date(),
          })
          .where(eq(schema.secrets.id, secretId))
          .returning();
        await audit(tx, auth, {
          action: body.value ? 'secret.update' : 'secret.rename',
          projectId,
          target: updated!.label,
        });
        return updated!;
      });
      return c.json(toSecretMeta(row));
    } catch (error) {
      if (isUniqueViolation(error)) throw labelTaken();
      throw error;
    }
  });

  app.delete('/:secretId', async (c) => {
    const auth = c.get('auth');
    const projectId = idParam(c, 'projectId');
    await requireMembership(db, projectId, auth.user.id, { role: 'editor' });
    const secretId = idParam(c, 'secretId');
    const [owned] = await db
      .select({ id: schema.secrets.id })
      .from(schema.secrets)
      .where(and(eq(schema.secrets.id, secretId), eq(schema.secrets.projectId, projectId)));
    if (owned) await dropSharesOfSecret(db, secretId);
    const [removed] = await db
      .delete(schema.secrets)
      .where(
        and(eq(schema.secrets.id, idParam(c, 'secretId')), eq(schema.secrets.projectId, projectId)),
      )
      .returning({ label: schema.secrets.label });
    if (!removed) throw notFound('secret not found');
    await audit(db, auth, { action: 'secret.delete', projectId, target: removed.label });
    return c.body(null, 204);
  });

  // Stars are per user and only mark a label the member can already see: no audit entry.
  app.put('/:secretId/favorite', async (c) => {
    const projectId = idParam(c, 'projectId');
    const userId = c.get('auth').user.id;
    await requireMembership(db, projectId, userId, { role: 'viewer', allowPending: true });
    const secret = await findSecret(projectId, idParam(c, 'secretId'));
    await db.insert(schema.favorites).values({ userId, secretId: secret.id }).onConflictDoNothing();
    return c.body(null, 204);
  });

  app.delete('/:secretId/favorite', async (c) => {
    const projectId = idParam(c, 'projectId');
    const userId = c.get('auth').user.id;
    await requireMembership(db, projectId, userId, { role: 'viewer', allowPending: true });
    const secret = await findSecret(projectId, idParam(c, 'secretId'));
    await db
      .delete(schema.favorites)
      .where(and(eq(schema.favorites.userId, userId), eq(schema.favorites.secretId, secret.id)));
    return c.body(null, 204);
  });

  app.get('/:secretId/versions', async (c) => {
    const projectId = idParam(c, 'projectId');
    await requireMembership(db, projectId, c.get('auth').user.id, { role: 'viewer' });
    const secret = await findSecret(projectId, idParam(c, 'secretId'));
    const rows = await db
      .select({
        version: schema.secretVersions.version,
        createdAt: schema.secretVersions.createdAt,
        createdByEmail: schema.users.email,
      })
      .from(schema.secretVersions)
      .leftJoin(schema.users, eq(schema.users.id, schema.secretVersions.createdBy))
      .where(eq(schema.secretVersions.secretId, secret.id))
      .orderBy(desc(schema.secretVersions.version));
    const versions: SecretVersionMeta[] = rows.map((row) => ({
      version: row.version,
      createdAt: row.createdAt.toISOString(),
      createdByEmail: row.createdByEmail,
    }));
    return c.json({ versions });
  });

  return app;
}
