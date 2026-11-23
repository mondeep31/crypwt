import { instanceInviteRequest } from '@crypwt/shared';
import { Hono } from 'hono';
import type { AppEnv, Deps } from '../context';
import { idParam, parseBody } from '../lib/http';
import { requireSession } from '../lib/sessions';
import { deleteUser, disableUser, enableUser, listUsers } from '../services/admin';
import { inviteToInstance } from '../services/sharing';

/** Instance administration. Every route here checks `users.is_admin`. */
export function adminRoutes(deps: Deps) {
  const { db } = deps;
  const app = new Hono<AppEnv>();
  app.use('*', requireSession(deps));

  app.post('/invites', async (c) => {
    const body = await parseBody(c, instanceInviteRequest);
    return c.json(await inviteToInstance(deps, c.get('auth'), body.email), 201);
  });

  app.get('/users', async (c) => c.json({ users: await listUsers(db, c.get('auth')) }));

  app.post('/users/:userId/disable', async (c) =>
    c.json(await disableUser(deps, c.get('auth'), idParam(c, 'userId'))),
  );

  app.post('/users/:userId/enable', async (c) =>
    c.json(await enableUser(deps, c.get('auth'), idParam(c, 'userId'))),
  );

  app.delete('/users/:userId', async (c) => {
    await deleteUser(deps, c.get('auth'), idParam(c, 'userId'), 'admin');
    return c.body(null, 204);
  });

  return app;
}
