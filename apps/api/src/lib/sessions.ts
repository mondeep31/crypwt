import { and, eq, gt, inArray, ne } from 'drizzle-orm';
import type { Context, MiddlewareHandler } from 'hono';
import { deleteCookie, getCookie, setCookie } from 'hono/cookie';
import type { Config } from '../config';
import type { AppEnv, Deps, UserRow } from '../context';
import type { Db, Tx } from '../db';
import { schema } from '../db';
import { forbidden, unauthorized } from './http';
import { hashToken, isTokenOfKind, newToken } from './secrets';

const MINUTE = 60_000;
const DAY = 24 * 60 * MINUTE;
export const SESSION_TTL_MS = { web: 7 * DAY, cli: 30 * DAY, recovery: 10 * MINUTE } as const;

/** `__Host-` pins the cookie to this exact host over HTTPS; browsers refuse it otherwise. */
export function cookieName(config: Config): string {
  return config.cookieSecure ? '__Host-crypwt' : 'crypwt_session';
}

export async function createSession(
  db: Db | Tx,
  userId: string,
  kind: keyof typeof SESSION_TTL_MS,
  meta: { ip: string; userAgent: string | null },
): Promise<string> {
  const { token, hash } = newToken(kind === 'recovery' ? 'recovery' : 'session');
  await db.insert(schema.sessions).values({
    userId,
    tokenHash: hash,
    kind,
    ip: meta.ip,
    userAgent: meta.userAgent?.slice(0, 256) ?? null,
    expiresAt: new Date(Date.now() + SESSION_TTL_MS[kind]),
  });
  return token;
}

export function setSessionCookie(c: Context, config: Config, token: string): void {
  setCookie(c, cookieName(config), token, {
    httpOnly: true,
    secure: config.cookieSecure,
    sameSite: 'Strict',
    path: '/',
    maxAge: SESSION_TTL_MS.web / 1000,
  });
}

export function clearSessionCookie(c: Context, config: Config): void {
  deleteCookie(c, cookieName(config), { path: '/', secure: config.cookieSecure });
}

export async function revokeSessions(
  db: Db | Tx,
  userId: string,
  exceptId?: string,
): Promise<void> {
  await db
    .delete(schema.sessions)
    .where(
      exceptId
        ? and(eq(schema.sessions.userId, userId), ne(schema.sessions.id, exceptId))
        : eq(schema.sessions.userId, userId),
    );
}

/** Disabled accounts are refused only after their credentials check out, so nothing leaks. */
export const accountDisabled = () =>
  forbidden('this account is disabled; ask an administrator', 'account_disabled');

function bearer(c: Context): string | undefined {
  const header = c.req.header('authorization');
  return header?.toLowerCase().startsWith('bearer ') ? header.slice(7).trim() : undefined;
}

export function bearerToken(c: Context): string | undefined {
  return bearer(c);
}

/**
 * Authenticates a dashboard cookie or a CLI bearer session.
 * API tokens are deliberately not accepted here: they only open the MCP endpoint,
 * so an agent credential can never reach a route that returns ciphertext.
 */
export function requireSession(deps: Deps): MiddlewareHandler<AppEnv> {
  return async (c, next) => {
    const fromHeader = bearer(c);
    const fromCookie = fromHeader ? undefined : getCookie(c, cookieName(deps.config));
    const token = fromHeader ?? fromCookie;
    if (!token || !isTokenOfKind(token, 'session')) throw unauthorized();

    // Cookies are sent by the browser on its own, so an unsafe request must prove it came from the dashboard.
    if (fromCookie && !['GET', 'HEAD'].includes(c.req.method)) {
      if (c.req.header('origin') !== deps.config.webOrigin) throw forbidden('origin not allowed');
    }

    const now = new Date();
    const [row] = await deps.db
      .select({ session: schema.sessions, user: schema.users })
      .from(schema.sessions)
      .innerJoin(schema.users, eq(schema.users.id, schema.sessions.userId))
      .where(
        and(
          eq(schema.sessions.tokenHash, hashToken(token)),
          inArray(schema.sessions.kind, ['web', 'cli']),
          gt(schema.sessions.expiresAt, now),
        ),
      )
      .limit(1);
    if (!row) throw unauthorized('session expired, log in again', 'session_expired');
    if (row.user.disabledAt) throw accountDisabled();

    if (now.getTime() - row.session.lastUsedAt.getTime() > MINUTE) {
      await deps.db
        .update(schema.sessions)
        .set({ lastUsedAt: now })
        .where(eq(schema.sessions.id, row.session.id));
    }

    c.set('auth', {
      user: row.user as UserRow,
      via: row.session.kind as 'web' | 'cli',
      ip: c.get('ip'),
      sessionId: row.session.id,
    });
    await next();
  };
}
