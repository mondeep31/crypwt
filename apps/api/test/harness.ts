import { createAccount, type KdfParams, type NewAccount } from '@crypwt/crypto';
import { createApiClient, Vault, type ApiClient } from '@crypwt/shared';
import { PGlite } from '@electric-sql/pglite';
import { drizzle } from 'drizzle-orm/pglite';
import { migrate } from 'drizzle-orm/pglite/migrator';
import { fileURLToPath } from 'node:url';
import { createApp } from '../src/app';
import type { Config } from '../src/config';
import { schema, type Db } from '../src/db';
import { RateLimiter } from '../src/lib/rate-limit';
import { memoryUnlockStore } from '../src/lib/unlock-store';

export const WEB_ORIGIN = 'https://vault.test';
export const PASSWORD = 'correct horse battery staple';
/** The lowest parameters the client accepts, to keep the suite quick. */
export const FAST_KDF: KdfParams = {
  algorithm: 'argon2id',
  memoryKiB: 19 * 1024,
  iterations: 2,
  parallelism: 1,
};

class Unlimited extends RateLimiter {
  override hit(): void {}
}

export interface TestUser {
  email: string;
  password: string;
  keys: NewAccount;
  token: string;
  api: ApiClient;
  vault: Vault;
}

/**
 * Booting PGlite and running every migration costs about half a second, so each test file
 * (each worker) does it once and later harnesses start from emptied tables instead.
 * So only one harness may be in use at a time within a file: creating one empties the database.
 */
let shared: Promise<{ pg: PGlite; truncate: string }> | undefined;

async function migratedDatabase(): Promise<PGlite> {
  shared ??= (async () => {
    const pg = new PGlite();
    await migrate(drizzle(pg, { schema }), {
      migrationsFolder: fileURLToPath(new URL('../drizzle', import.meta.url)),
    });
    const { rows } = await pg.query<{ tables: string }>(
      `select string_agg(format('%I.%I', schemaname, tablename), ', ') as tables
         from pg_tables where schemaname = 'public'`,
    );
    return { pg, truncate: `truncate ${rows[0]!.tables} restart identity cascade` };
  })();
  const { pg, truncate } = await shared;
  // Every harness starts from an empty, fully migrated database, as if freshly created.
  await pg.exec(truncate);
  return pg;
}

export async function createHarness(overrides: Partial<Config> = {}, limiter?: RateLimiter) {
  const pg = await migratedDatabase();
  const db = drizzle(pg, { schema }) as unknown as Db;

  const sentInvites: { to: string; url: string }[] = [];
  const sentNotifications: { to: string; subject: string; text: string }[] = [];
  const mailer = {
    sendInvite: async () => false,
    sendNotification: async (to: string, subject: string, text: string) => {
      sentNotifications.push({ to, subject, text });
      return true;
    },
  };
  const config: Config = {
    env: 'test',
    port: 0,
    host: '127.0.0.1',
    databaseUrl: 'pglite',
    redisUrl: 'memory',
    webOrigin: WEB_ORIGIN,
    encryptionKey: Buffer.alloc(32, 7),
    allowOpenSignup: false,
    trustProxy: 0,
    mailFrom: 'test@localhost',
    cookieSecure: true,
    ...overrides,
  };
  const activeLimiter = limiter ?? new Unlimited();
  let clock = 0;
  const unlocks = memoryUnlockStore(() => Date.now() + clock);
  const app = createApp({
    db,
    config,
    limiter: activeLimiter,
    unlocks,
    mailer,
  });

  const request = (path: string, init?: RequestInit) => app.request(`http://api.test${path}`, init);

  function client(token?: string): ApiClient {
    return createApiClient({
      baseUrl: 'http://api.test',
      token: () => token,
      fetch: ((input: string | URL | Request, init?: RequestInit) =>
        app.request(input as string, init)) as typeof fetch,
    });
  }

  async function signUp(email: string, inviteToken?: string): Promise<TestUser> {
    const keys = await createAccount(PASSWORD, FAST_KDF);
    const { account, token } = await client().auth.register({
      email,
      authKey: keys.authKey,
      kdfSalt: keys.kdfSalt,
      kdfParams: keys.kdfParams,
      wrappedAccountKey: keys.wrappedAccountKey,
      recoveryAuthKey: keys.recoveryAuthKey,
      recoveryWrappedAccountKey: keys.recoveryWrappedAccountKey,
      publicKey: keys.publicKey,
      wrappedPrivateKey: keys.wrappedPrivateKey,
      inviteToken,
      client: 'cli',
    });
    const api = client(token);
    return {
      email,
      password: PASSWORD,
      keys,
      token: token!,
      api,
      vault: Vault.fromAccountKey(api, account, keys.accountKey),
    };
  }

  /** Registers a later user the way a real one arrives: through an invite from the admin. */
  async function signUpInvited(admin: TestUser, email: string): Promise<TestUser> {
    const { inviteUrl } = await admin.api.admin.invite(email);
    return signUp(email, new URL(inviteUrl!).searchParams.get('invite')!);
  }

  async function mcp(token: string | undefined, method: string, params: unknown = {}) {
    const response = await request('/mcp', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
        ...(token ? { authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    });
    const text = await response.text();
    return { status: response.status, text, body: text ? JSON.parse(text) : undefined };
  }

  async function callTool(token: string, name: string, args: Record<string, unknown> = {}) {
    const { body, text } = await mcp(token, 'tools/call', { name, arguments: args });
    const result = body.result as { isError?: boolean; content: { text: string }[] };
    const payload = result.content[0]!.text;
    return { isError: result.isError === true, text: payload, raw: text, data: safeJson(payload) };
  }

  return {
    app,
    db,
    config,
    request,
    client,
    signUp,
    signUpInvited,
    mcp,
    callTool,
    sentInvites,
    sentNotifications,
    mailer,
    unlocks,
    /** Moves the unlock store's clock forward, to test expiry without waiting. */
    advanceUnlockClock: (ms: number) => {
      clock += ms;
    },
    close: async () => {
      activeLimiter.stop();
      // The database stays open for the next harness in this file; it goes with the worker.
    },
  };
}

// Tool output shape varies per tool; tests assert on it directly.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function safeJson(text: string): any {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

export type Harness = Awaited<ReturnType<typeof createHarness>>;
