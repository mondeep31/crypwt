import { serve } from '@hono/node-server';
import { lt } from 'drizzle-orm';
import { fileURLToPath } from 'node:url';
import { createApp } from './app';
import { loadConfig } from './config';
import { connect, schema } from './db';
import { createMailer } from './lib/mailer';
import { processOutbox } from './lib/notify';
import { RateLimiter } from './lib/rate-limit';
import { connectUnlockStore } from './lib/unlock-store';

// `src/index.ts` and the bundled `dist/index.js` both sit one level below the package root.
const MIGRATIONS_DIR = fileURLToPath(new URL('../drizzle', import.meta.url));

async function main() {
  const config = loadConfig();
  const { db, close } = await connect(config.databaseUrl, MIGRATIONS_DIR);
  const unlocks = await connectUnlockStore(config.redisUrl);
  const limiter = new RateLimiter();
  const mailer = createMailer(config);
  const app = createApp({ db, config, mailer, limiter, unlocks });

  const purge = async () => {
    const now = new Date();
    await db.delete(schema.sessions).where(lt(schema.sessions.expiresAt, now));
    await db.delete(schema.invites).where(lt(schema.invites.expiresAt, now));
  };
  await purge();
  const purgeTimer = setInterval(
    () => purge().catch((e) => console.error('purge failed:', e)),
    3_600_000,
  );
  purgeTimer.unref();

  // Watcher emails and org webhooks queued by the audit log.
  let delivering = false;
  const outboxTimer = setInterval(() => {
    if (delivering) return;
    delivering = true;
    processOutbox({ db, config, mailer })
      .catch((e) => console.error('outbox delivery failed:', e))
      .finally(() => {
        delivering = false;
      });
  }, 10_000);
  outboxTimer.unref();

  const server = serve({ fetch: app.fetch, port: config.port, hostname: config.host }, (info) => {
    console.log(`crypwt api listening on ${info.address}:${info.port}`);
  });

  const shutdown = () => {
    clearInterval(outboxTimer);
    server.close(() => {
      limiter.stop();
      void Promise.allSettled([close(), unlocks.close()]).finally(() => process.exit(0));
    });
    setTimeout(() => process.exit(1), 10_000).unref();
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

main().catch((error) => {
  console.error(error instanceof Error ? error.message : error);
  process.exit(1);
});
