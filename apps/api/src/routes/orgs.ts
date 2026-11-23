import {
  auditQuerySchema,
  createOrgRequest,
  createWebhookRequest,
  orgMemberRequest,
  orgTemplatesRequest,
  updateOrgMemberRequest,
  updateOrgRequest,
  updateWebhookRequest,
} from '@crypwt/shared';
import { Hono } from 'hono';
import type { AppEnv, Deps } from '../context';
import { badRequest, idParam, parseBody } from '../lib/http';
import { requireSession } from '../lib/sessions';
import {
  addOrgMember,
  createOrg,
  deleteOrg,
  ensurePersonalOrg,
  getOrg,
  getOrgTemplates,
  listOrgMembers,
  listOrgs,
  orgAudit,
  orgAuditFilters,
  removeOrgMember,
  renameOrg,
  revokeOrgInvite,
  setOrgMemberRole,
  setOrgTemplates,
  updateOrgPolicy,
} from '../services/orgs';
import {
  createWebhook,
  listWebhooks,
  removeWebhook,
  rotateWebhookSecret,
  testWebhook,
  updateWebhook,
} from '../services/webhooks';

export function orgRoutes(deps: Deps) {
  const { db } = deps;
  const app = new Hono<AppEnv>();
  app.use('*', requireSession(deps));

  app.get('/', async (c) => {
    const userId = c.get('auth').user.id;
    // Accounts from before personal vaults get theirs on first listing.
    await ensurePersonalOrg(db, userId);
    return c.json({ orgs: await listOrgs(db, userId) });
  });

  app.post('/', async (c) => {
    const { name } = await parseBody(c, createOrgRequest);
    return c.json(await createOrg(deps, c.get('auth'), name), 201);
  });

  app.get('/:orgId', async (c) =>
    c.json(await getOrg(db, c.get('auth').user.id, idParam(c, 'orgId'))),
  );

  app.patch('/:orgId', async (c) => {
    const auth = c.get('auth');
    const orgId = idParam(c, 'orgId');
    const { name, policy } = await parseBody(c, updateOrgRequest);
    // The policy goes first: an owner turning two-factor off may rename in the same request.
    let org = policy ? await updateOrgPolicy(deps, auth, orgId, policy) : undefined;
    if (name) org = await renameOrg(deps, auth, orgId, name);
    return c.json(org ?? (await getOrg(db, auth.user.id, orgId)));
  });

  app.delete('/:orgId', async (c) => {
    await deleteOrg(deps, c.get('auth'), idParam(c, 'orgId'));
    return c.body(null, 204);
  });

  app.get('/:orgId/audit', async (c) => {
    const query = auditQuerySchema.safeParse(c.req.query());
    if (!query.success) throw badRequest(query.error.issues[0]?.message ?? 'invalid query');
    return c.json(await orgAudit(db, c.get('auth'), idParam(c, 'orgId'), query.data));
  });

  app.get('/:orgId/audit/filters', async (c) =>
    c.json(await orgAuditFilters(db, c.get('auth'), idParam(c, 'orgId'))),
  );

  app.get('/:orgId/members', async (c) =>
    c.json(await listOrgMembers(db, c.get('auth'), idParam(c, 'orgId'))),
  );

  app.post('/:orgId/members', async (c) => {
    const body = await parseBody(c, orgMemberRequest);
    return c.json(
      await addOrgMember(deps, c.get('auth'), idParam(c, 'orgId'), body.email, body.role),
      201,
    );
  });

  app.patch('/:orgId/members/:userId', async (c) => {
    const { role } = await parseBody(c, updateOrgMemberRequest);
    await setOrgMemberRole(deps, c.get('auth'), idParam(c, 'orgId'), idParam(c, 'userId'), role);
    return c.body(null, 204);
  });

  app.delete('/:orgId/members/:userId', async (c) => {
    await removeOrgMember(deps, c.get('auth'), idParam(c, 'orgId'), idParam(c, 'userId'));
    return c.body(null, 204);
  });

  app.delete('/:orgId/invites/:inviteId', async (c) => {
    await revokeOrgInvite(deps, c.get('auth'), idParam(c, 'orgId'), idParam(c, 'inviteId'));
    return c.body(null, 204);
  });

  // --- secret templates (members read, owners replace) --------------------------

  app.get('/:orgId/templates', async (c) =>
    c.json({ templates: await getOrgTemplates(db, c.get('auth'), idParam(c, 'orgId')) }),
  );

  app.put('/:orgId/templates', async (c) => {
    const { templates } = await parseBody(c, orgTemplatesRequest);
    return c.json({
      templates: await setOrgTemplates(deps, c.get('auth'), idParam(c, 'orgId'), templates),
    });
  });

  // --- webhooks (org owners) -------------------------------------------------

  app.get('/:orgId/webhooks', async (c) =>
    c.json({ webhooks: await listWebhooks(deps, c.get('auth'), idParam(c, 'orgId')) }),
  );

  app.post('/:orgId/webhooks', async (c) => {
    const body = await parseBody(c, createWebhookRequest);
    return c.json(await createWebhook(deps, c.get('auth'), idParam(c, 'orgId'), body), 201);
  });

  app.patch('/:orgId/webhooks/:webhookId', async (c) => {
    const body = await parseBody(c, updateWebhookRequest);
    const auth = c.get('auth');
    return c.json(
      await updateWebhook(deps, auth, idParam(c, 'orgId'), idParam(c, 'webhookId'), body),
    );
  });

  app.post('/:orgId/webhooks/:webhookId/rotate-secret', async (c) =>
    c.json(
      await rotateWebhookSecret(deps, c.get('auth'), idParam(c, 'orgId'), idParam(c, 'webhookId')),
    ),
  );

  app.delete('/:orgId/webhooks/:webhookId', async (c) => {
    await removeWebhook(deps, c.get('auth'), idParam(c, 'orgId'), idParam(c, 'webhookId'));
    return c.body(null, 204);
  });

  app.post('/:orgId/webhooks/:webhookId/test', async (c) =>
    c.json(await testWebhook(deps, c.get('auth'), idParam(c, 'orgId'), idParam(c, 'webhookId'))),
  );

  return app;
}
