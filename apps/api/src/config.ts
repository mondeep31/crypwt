import { z } from 'zod';

const bool = z
  .enum(['true', 'false', '1', '0'])
  .default('false')
  .transform((v) => v === 'true' || v === '1');

const schema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  PORT: z.coerce.number().int().min(1).max(65535).default(4000),
  HOST: z.string().default('0.0.0.0'),
  DATABASE_URL: z.string().min(1),
  /** Holds short-lived state such as web unlock windows. */
  REDIS_URL: z.string().min(1),
  /** Public origin of the dashboard. Used for the CSRF origin check and invite links. */
  WEB_ORIGIN: z.url().transform((v) => new URL(v).origin),
  /** 32 random bytes, base64. Encrypts server-held data such as account 2FA seeds. */
  APP_ENCRYPTION_KEY: z.string().transform((value, ctx) => {
    const key = Buffer.from(value, 'base64');
    if (key.length !== 32) {
      ctx.addIssue({
        code: 'custom',
        message: 'must be 32 bytes, base64 encoded (openssl rand -base64 32)',
      });
      return z.NEVER;
    }
    return key;
  }),
  ALLOW_OPEN_SIGNUP: bool,
  /**
   * Number of reverse proxies you control between the client and this server.
   * The client address is read that many entries from the right of X-Forwarded-For,
   * so a value the client sends itself is never trusted. 0 ignores the header.
   */
  TRUST_PROXY: z.coerce.number().int().min(0).max(5).default(0),
  SMTP_URL: z.string().optional(),
  MAIL_FROM: z.string().default('crypwt <no-reply@localhost>'),
  /**
   * Lets org webhooks reach private, loopback and link-local addresses (and plain http on
   * localhost). Off by default so a webhook cannot be pointed at internal services.
   */
  WEBHOOK_ALLOW_PRIVATE: bool,
});

export interface Config {
  env: 'development' | 'test' | 'production';
  port: number;
  host: string;
  databaseUrl: string;
  redisUrl: string;
  webOrigin: string;
  encryptionKey: Buffer;
  allowOpenSignup: boolean;
  trustProxy: number;
  smtpUrl?: string;
  mailFrom: string;
  cookieSecure: boolean;
  /** Optional so existing callers and test configs keep compiling; absent means false. */
  webhookAllowPrivate?: boolean;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const parsed = schema.safeParse(env);
  if (!parsed.success) {
    const problems = parsed.error.issues
      .map((i) => `  ${i.path.join('.')}: ${i.message}`)
      .join('\n');
    throw new Error(`invalid configuration:\n${problems}`);
  }
  const v = parsed.data;
  return {
    env: v.NODE_ENV,
    port: v.PORT,
    host: v.HOST,
    databaseUrl: v.DATABASE_URL,
    redisUrl: v.REDIS_URL,
    webOrigin: v.WEB_ORIGIN,
    encryptionKey: v.APP_ENCRYPTION_KEY,
    allowOpenSignup: v.ALLOW_OPEN_SIGNUP,
    trustProxy: v.TRUST_PROXY,
    smtpUrl: v.SMTP_URL || undefined,
    mailFrom: v.MAIL_FROM,
    cookieSecure: v.WEB_ORIGIN.startsWith('https://'),
    webhookAllowPrivate: v.WEBHOOK_ALLOW_PRIVATE,
  };
}
