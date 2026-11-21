import { getConnInfo } from '@hono/node-server/conninfo';
import { Hono } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import { secureHeaders } from 'hono/secure-headers';
import type { AppEnv, Deps } from './context';
import { HttpError } from './lib/http';
import { mcpRoutes } from './mcp/server';
import { accountRoutes } from './routes/account';
import { adminRoutes } from './routes/admin';
import { attachmentRoutes } from './routes/attachments';
import { authRoutes } from './routes/auth';
import { orgRoutes } from './routes/orgs';
import { projectRoutes } from './routes/projects';
import { secretRoutes } from './routes/secrets';
import { shareRoutes } from './routes/shares';

const DEFAULT_BODY_LIMIT = 2 * 1024 * 1024;

export function createApp(deps: Deps) {
  const { config, limiter } = deps;
  const app = new Hono<AppEnv>();

  app.use('*', secureHeaders());

  app.use('*', async (c, next) => {
    let ip = 'unknown';
    const forwarded = config.trustProxy > 0 ? c.req.header('x-forwarded-for') : undefined;
    const hops =
      forwarded
        ?.split(',')
        .map((part) => part.trim())
        .filter(Boolean) ?? [];
    if (hops.length > 0) {
      // Each trusted proxy appends the address it saw; anything further left is client-supplied.
      ip = hops[Math.max(0, hops.length - config.trustProxy)]!;
    } else {
      try {
        ip = getConnInfo(c).remote.address ?? 'unknown';
      } catch {
        // No socket, e.g. in-process test requests.
      }
    }
    c.set('ip', ip);
    limiter.hit(`all:${ip}`, 600, 60_000);

    // No CORS headers are ever sent, so other origins cannot read responses. This
    // additionally refuses state-changing requests a foreign page tries to send blind.
    const origin = c.req.header('origin');
    if (origin && origin !== config.webOrigin && !['GET', 'HEAD'].includes(c.req.method)) {
      throw new HttpError(403, 'forbidden', 'origin not allowed');
    }

    await next();
    // Responses carry key material and ciphertext; nothing may be cached.
    c.header('cache-control', 'no-store');
  });

  // The rotation and attachment upload routes set their own larger limits; everything else is small.
  app.use('*', async (c, next) => {
    if (c.req.path.endsWith('/rotation')) return next();
    if (c.req.method === 'POST' && /\/attachments\/?$/.test(c.req.path)) return next();
    return bodyLimit({
      maxSize: DEFAULT_BODY_LIMIT,
      onError: () => {
        throw new HttpError(413, 'payload_too_large', 'request body too large');
      },
    })(c, next);
  });

  app.get('/health', (c) => c.json({ status: 'ok' }));
  app.route('/v1/auth', authRoutes(deps));
  app.route('/v1/account', accountRoutes(deps));
  app.route('/v1/orgs', orgRoutes(deps));
  app.route('/v1/admin', adminRoutes(deps));
  app.route('/v1/projects/:projectId/secrets/:secretId/attachments', attachmentRoutes(deps));
  app.route('/v1/projects/:projectId/secrets', secretRoutes(deps));
  // Before the project routes: their session check covers all of /v1, and opening a link is public.
  app.route('/v1', shareRoutes(deps));
  app.route('/v1', projectRoutes(deps));
  app.route('/mcp', mcpRoutes(deps));

  app.notFound((c) => c.json({ error: { code: 'not_found', message: 'not found' } }, 404));

  app.onError((error, c) => {
    c.header('cache-control', 'no-store');
    if (error instanceof HttpError) {
      return c.json({ error: { code: error.code, message: error.message } }, error.status);
    }
    // Details stay in the server log. Clients get nothing that could describe internals.
    console.error(`${c.req.method} ${c.req.path} failed:`, error);
    return c.json({ error: { code: 'internal_error', message: 'internal error' } }, 500);
  });

  return app;
}
