import type { InferSelectModel } from 'drizzle-orm';
import type { Config } from './config';
import type { Db, schema } from './db';
import type { Mailer } from './lib/mailer';
import type { RateLimiter } from './lib/rate-limit';
import type { UnlockStore } from './lib/unlock-store';

export type UserRow = InferSelectModel<typeof schema.users>;

export interface Deps {
  db: Db;
  config: Config;
  mailer: Mailer;
  limiter: RateLimiter;
  unlocks: UnlockStore;
}

/** Who is acting, and through which channel. Carried into services and the audit log. */
export interface Actor {
  user: UserRow;
  via: 'web' | 'cli' | 'mcp';
  ip: string;
}

export interface SessionAuth extends Actor {
  via: 'web' | 'cli';
  sessionId: string;
}

export type AppEnv = {
  Variables: {
    ip: string;
    auth: SessionAuth;
  };
};
