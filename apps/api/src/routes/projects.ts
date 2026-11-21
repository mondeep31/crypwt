import {
  createProjectRequest,
  fulfilKeyRequest,
  rotateProjectRequest,
  shareRequest,
  updateMemberRequest,
  updateProjectRequest,
  idSchema,
  type RotationMaterial,
} from '@crypwt/shared';
import { and, eq } from 'drizzle-orm';
import { Hono } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import type { AppEnv, Deps } from '../context';
import { schema } from '../db';
import { audit } from '../lib/audit';
import {
  badRequest,
  conflict,
  forbidden,
  HttpError,
  idParam,
  notFound,
  parseBody,
} from '../lib/http';
import { requireSession } from '../lib/sessions';
import {
  getProject,
  isLastKeyedOwner,
  LAST_OWNER_MESSAGE,
  listProjects,
  lockProject,
  requireMembership,
  requireOrgRole,
  requireProjectManager,
} from '../services/access';
import {
  listKeyRequests,
  listMembers,
  removeMember,
  revokeInvite,
  shareProject,
} from '../services/sharing';
import { unwatchProject, watchProject, withWatching } from '../services/watches';

const ROTATION_BODY_LIMIT = 64 * 1024 * 1024;

export function projectRoutes(deps: Deps) {
  const { db } = deps;
  const app = new Hono<AppEnv>();
  app.use('*', requireSession(deps));

  app.get('/projects', async (c) => {
    const orgId = c.req.query('orgId');
    if (orgId !== undefined && !idSchema.safeParse(orgId).success) {
      throw badRequest('invalid orgId');
    }
    const userId = c.get('auth').user.id;
    const projects = await listProjects(db, userId, { orgId });
    return c.json({ projects: await withWatching(db, userId, projects) });
  });

  app.post('/projects', async (c) => {
    const auth = c.get('auth');
    const body = await parseBody(c, createProjectRequest);
    // Any member of the org may start a project in it and becomes its owner.
    await requireOrgRole(db, body.orgId, auth.user.id, 'member');
    await db.transaction(async (tx) => {
      const inserted = await tx
        .insert(schema.projects)
        .values({
          id: body.id,
          orgId: body.orgId,
          name: body.name,
          description: body.description,
          createdBy: auth.user.id,
        })
        .onConflictDoNothing()
        .returning({ id: schema.projects.id });
      if (inserted.length === 0) throw conflict('project id already exists');
      await tx.insert(schema.projectMembers).values({
        projectId: body.id,
        userId: auth.user.id,
        role: 'owner',
        status: 'active',
        wrappedProjectKey: body.wrappedProjectKey,
        grantedBy: auth.user.id,
        grantedVia: auth.via,
      });
      await audit(tx, auth, { action: 'project.create', projectId: body.id, target: body.name });
    });
    return c.json(await getProject(db, auth.user.id, body.id), 201);
  });

  app.get('/projects/:projectId', async (c) => {
    const userId = c.get('auth').user.id;
    const project = await getProject(db, userId, idParam(c, 'projectId'));
    return c.json(await withWatching(db, userId, project));
  });

  // --- watching: email notices when the project changes ----------------------

  app.put('/projects/:projectId/watch', async (c) => {
    await watchProject(db, c.get('auth').user.id, idParam(c, 'projectId'));
    return c.body(null, 204);
  });

  app.delete('/projects/:projectId/watch', async (c) => {
    await unwatchProject(db, c.get('auth').user.id, idParam(c, 'projectId'));
    return c.body(null, 204);
  });

  app.patch('/projects/:projectId', async (c) => {
    const auth = c.get('auth');
    const projectId = idParam(c, 'projectId');
    const body = await parseBody(c, updateProjectRequest);
    await requireProjectManager(db, projectId, auth.user.id);
    await db.update(schema.projects).set(body).where(eq(schema.projects.id, projectId));
    await audit(db, auth, { action: 'project.update', projectId, target: body.name });
    return c.json(await getProject(db, auth.user.id, projectId));
  });

  app.delete('/projects/:projectId', async (c) => {
    const auth = c.get('auth');
    const projectId = idParam(c, 'projectId');
    const { project } = await requireProjectManager(db, projectId, auth.user.id);
    await db.delete(schema.projects).where(eq(schema.projects.id, projectId));
    // The project row is gone, so this entry is recorded against the org only.
    await audit(db, auth, { action: 'project.delete', orgId: project.orgId, target: project.name });
    return c.body(null, 204);
  });

  // --- members -------------------------------------------------------------

  app.get('/projects/:projectId/members', async (c) =>
    c.json(await listMembers(db, c.get('auth'), idParam(c, 'projectId'))),
  );

  app.post('/projects/:projectId/members', async (c) => {
    const body = await parseBody(c, shareRequest);
    return c.json(
      await shareProject(deps, c.get('auth'), idParam(c, 'projectId'), body.email, body.role),
      201,
    );
  });

  app.patch('/projects/:projectId/members/:userId', async (c) => {
    const auth = c.get('auth');
    const projectId = idParam(c, 'projectId');
    const userId = idParam(c, 'userId');
    const { role } = await parseBody(c, updateMemberRequest);
    if (userId === auth.user.id) throw badRequest('you cannot change your own role');

    await db.transaction(async (tx) => {
      await lockProject(tx, projectId, 'update');
      await requireProjectManager(tx, projectId, auth.user.id);
      const [target] = await tx
        .select({
          role: schema.projectMembers.role,
          status: schema.projectMembers.status,
          email: schema.users.email,
        })
        .from(schema.projectMembers)
        .innerJoin(schema.users, eq(schema.users.id, schema.projectMembers.userId))
        .where(
          and(
            eq(schema.projectMembers.projectId, projectId),
            eq(schema.projectMembers.userId, userId),
          ),
        )
        .limit(1);
      if (!target) throw notFound('member not found');
      if (target.role === role) return;
      if (role !== 'owner' && (await isLastKeyedOwner(tx, projectId, target))) {
        throw forbidden(LAST_OWNER_MESSAGE, 'owner_required');
      }
      await tx
        .update(schema.projectMembers)
        .set({ role })
        .where(
          and(
            eq(schema.projectMembers.projectId, projectId),
            eq(schema.projectMembers.userId, userId),
          ),
        );
      await audit(tx, auth, {
        action: 'member.role',
        projectId,
        target: `${target.email} to ${role}`,
      });
    });
    return c.body(null, 204);
  });

  app.delete('/projects/:projectId/members/:userId', async (c) => {
    await removeMember(deps, c.get('auth'), idParam(c, 'projectId'), idParam(c, 'userId'));
    return c.body(null, 204);
  });

  app.delete('/projects/:projectId/invites/:inviteId', async (c) => {
    await revokeInvite(deps, c.get('auth'), idParam(c, 'projectId'), idParam(c, 'inviteId'));
    return c.body(null, 204);
  });

  // --- key handover --------------------------------------------------------

  app.get('/key-requests', async (c) =>
    c.json({ requests: await listKeyRequests(db, c.get('auth').user.id) }),
  );

  app.put('/projects/:projectId/members/:userId/key', async (c) => {
    const auth = c.get('auth');
    const projectId = idParam(c, 'projectId');
    const userId = idParam(c, 'userId');
    const body = await parseBody(c, fulfilKeyRequest);

    await db.transaction(async (tx) => {
      await requireMembership(tx, projectId, auth.user.id, { role: 'owner' });
      const project = await lockProject(tx, projectId, 'share');
      if (project.keyVersion !== body.keyVersion) {
        throw conflict('project key has been rotated, retry', 'stale_key_version');
      }
      // Only a grant that is still pending can be keyed; this never overwrites an existing key.
      const updated = await tx
        .update(schema.projectMembers)
        .set({ wrappedProjectKey: body.wrappedProjectKey, status: 'active' })
        .where(
          and(
            eq(schema.projectMembers.projectId, projectId),
            eq(schema.projectMembers.userId, userId),
            eq(schema.projectMembers.status, 'pending_key'),
          ),
        )
        .returning({ userId: schema.projectMembers.userId });
      if (updated.length === 0) throw notFound('no pending grant for this member');
      const [recipient] = await tx
        .select({ email: schema.users.email })
        .from(schema.users)
        .where(eq(schema.users.id, userId));
      await audit(tx, auth, {
        action: 'member.key_handover',
        projectId,
        target: recipient?.email ?? userId,
      });
    });
    return c.body(null, 204);
  });

  // --- key rotation --------------------------------------------------------

  app.get('/projects/:projectId/rotation', async (c) => {
    const auth = c.get('auth');
    const projectId = idParam(c, 'projectId');
    const { project } = await requireMembership(db, projectId, auth.user.id, { role: 'owner' });
    const members = await db
      .select({
        userId: schema.users.id,
        email: schema.users.email,
        publicKey: schema.users.publicKey,
      })
      .from(schema.projectMembers)
      .innerJoin(schema.users, eq(schema.users.id, schema.projectMembers.userId))
      .where(
        and(
          eq(schema.projectMembers.projectId, projectId),
          eq(schema.projectMembers.status, 'active'),
        ),
      );
    const versions = await db
      .select({
        secretId: schema.secretVersions.secretId,
        version: schema.secretVersions.version,
        ciphertext: schema.secretVersions.ciphertext,
      })
      .from(schema.secretVersions)
      .innerJoin(schema.secrets, eq(schema.secrets.id, schema.secretVersions.secretId))
      .where(eq(schema.secrets.projectId, projectId));
    const attachments = await db
      .select({
        id: schema.secretAttachments.id,
        secretId: schema.secretAttachments.secretId,
        wrappedKey: schema.secretAttachments.wrappedKey,
      })
      .from(schema.secretAttachments)
      .where(eq(schema.secretAttachments.projectId, projectId));
    await audit(db, auth, { action: 'project.rotation_read', projectId });
    const material: RotationMaterial = {
      keyVersion: project.keyVersion,
      members,
      secrets: versions,
      attachments,
    };
    return c.json(material);
  });

  app.post(
    '/projects/:projectId/rotation',
    bodyLimit({
      maxSize: ROTATION_BODY_LIMIT,
      onError: () => {
        throw new HttpError(413, 'payload_too_large', 'request body too large');
      },
    }),
    async (c) => {
      const auth = c.get('auth');
      const projectId = idParam(c, 'projectId');
      const body = await parseBody(c, rotateProjectRequest);

      await db.transaction(async (tx) => {
        await requireMembership(tx, projectId, auth.user.id, { role: 'owner' });
        // Exclusive lock: writers take a shared lock, so nothing lands under the old key midway.
        const project = await lockProject(tx, projectId, 'update');
        if (body.keyVersion !== project.keyVersion + 1) {
          throw conflict('project key has already been rotated, retry', 'stale_key_version');
        }

        // The submission must cover exactly the current members and stored versions,
        // otherwise someone would be locked out or a version left under the old key.
        const activeMembers = await tx
          .select({ userId: schema.projectMembers.userId })
          .from(schema.projectMembers)
          .where(
            and(
              eq(schema.projectMembers.projectId, projectId),
              eq(schema.projectMembers.status, 'active'),
            ),
          );
        const submittedMembers = new Set(body.members.map((m) => m.userId));
        if (
          submittedMembers.size !== body.members.length ||
          submittedMembers.size !== activeMembers.length ||
          !activeMembers.every((m) => submittedMembers.has(m.userId))
        ) {
          throw conflict('membership changed during rotation, retry', 'rotation_mismatch');
        }

        const storedVersions = await tx
          .select({
            secretId: schema.secretVersions.secretId,
            version: schema.secretVersions.version,
          })
          .from(schema.secretVersions)
          .innerJoin(schema.secrets, eq(schema.secrets.id, schema.secretVersions.secretId))
          .where(eq(schema.secrets.projectId, projectId));
        const submittedVersions = new Set(body.secrets.map((s) => `${s.secretId}:${s.version}`));
        if (
          submittedVersions.size !== body.secrets.length ||
          submittedVersions.size !== storedVersions.length ||
          !storedVersions.every((s) => submittedVersions.has(`${s.secretId}:${s.version}`))
        ) {
          throw conflict('secrets changed during rotation, retry', 'rotation_mismatch');
        }

        // Attachment bytes stay as they are; only their data keys are re-wrapped.
        const storedAttachments = await tx
          .select({ id: schema.secretAttachments.id })
          .from(schema.secretAttachments)
          .where(eq(schema.secretAttachments.projectId, projectId));
        const submittedAttachments = new Set(body.attachments.map((a) => a.id));
        if (
          submittedAttachments.size !== body.attachments.length ||
          submittedAttachments.size !== storedAttachments.length ||
          !storedAttachments.every((a) => submittedAttachments.has(a.id))
        ) {
          throw conflict('attachments changed during rotation, retry', 'rotation_mismatch');
        }

        for (const member of body.members) {
          await tx
            .update(schema.projectMembers)
            .set({ wrappedProjectKey: member.wrappedProjectKey })
            .where(
              and(
                eq(schema.projectMembers.projectId, projectId),
                eq(schema.projectMembers.userId, member.userId),
              ),
            );
        }
        for (const secret of body.secrets) {
          await tx
            .update(schema.secretVersions)
            .set({ ciphertext: secret.ciphertext })
            .where(
              and(
                eq(schema.secretVersions.secretId, secret.secretId),
                eq(schema.secretVersions.version, secret.version),
              ),
            );
        }
        for (const attachment of body.attachments) {
          await tx
            .update(schema.secretAttachments)
            .set({ wrappedKey: attachment.wrappedKey, keyVersion: body.keyVersion })
            .where(
              and(
                eq(schema.secretAttachments.id, attachment.id),
                eq(schema.secretAttachments.projectId, projectId),
              ),
            );
        }
        await tx
          .update(schema.projects)
          .set({ keyVersion: body.keyVersion, needsRotation: false })
          .where(eq(schema.projects.id, projectId));
        await audit(tx, auth, {
          action: 'project.rotate_key',
          projectId,
          target: `v${body.keyVersion}`,
        });
      });
      return c.json(await getProject(db, auth.user.id, projectId));
    },
  );

  return app;
}
