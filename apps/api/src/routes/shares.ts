import { createShareRequest, openShareRequest } from '@crypwt/shared';
import { Hono } from 'hono';
import type { AppEnv, Deps } from '../context';
import { idParam, parseBody } from '../lib/http';
import { requireSession } from '../lib/sessions';
import { createShare, listMyShares, openShare, revokeShare, shareStatus } from '../services/shares';

/**
 * One-time links. Creating, listing and revoking need a session; checking and opening a
 * link are public, since the person opening it may have no account.
 */
export function shareRoutes(deps: Deps) {
  const { db, limiter } = deps;
  const app = new Hono<AppEnv>();
  const session = requireSession(deps);

  app.post('/projects/:projectId/shares', session, async (c) => {
    const body = await parseBody(c, createShareRequest);
    return c.json(await createShare(deps, c.get('auth'), idParam(c, 'projectId'), body), 201);
  });

  app.get('/shares', session, async (c) =>
    c.json({ shares: await listMyShares(db, c.get('auth').user.id) }),
  );

  app.delete('/shares/:shareId', session, async (c) => {
    await revokeShare(deps, c.get('auth'), idParam(c, 'shareId'));
    return c.body(null, 204);
  });

  app.get('/shares/:shareId/status', async (c) => {
    limiter.hit(`share:${c.get('ip')}`, 60, 60_000);
    return c.json(await shareStatus(db, idParam(c, 'shareId')));
  });

  app.post('/shares/:shareId/open', async (c) => {
    limiter.hit(`share:${c.get('ip')}`, 60, 60_000);
    const shareId = idParam(c, 'shareId');
    // Passcode guesses on one link, whoever makes them. The link also dies after a few.
    limiter.hit(`share-open:${shareId}`, 10, 60_000);
    const { verifier } = await parseBody(c, openShareRequest);
    return c.json({ ciphertext: await openShare(db, shareId, c.get('ip'), verifier) });
  });

  return app;
}
