import { generateTotpSecret, parseTotp, totpUri, verifyTotp } from '@crypwt/crypto';
import {
  addPasskeyRequest,
  cliLoginApproveRequest,
  changePasswordRequest,
  passkeyAssertionRequest,
  createTokenRequest,
  deleteAccountRequest,
  rotateRecoveryKeyRequest,
  totpDisableRequest,
  totpEnableRequest,
  updateAccountRequest,
  type ApiTokenInfo,
  type PasskeyUnlock,
  type SessionInfo,
  type UnlockGrant,
} from '@crypwt/shared';
import { and, desc, eq, gt, inArray } from 'drizzle-orm';
import { Hono } from 'hono';
import { randomBytes } from 'node:crypto';
import type { AppEnv, Deps, UserRow } from '../context';
import { schema } from '../db';
import { audit } from '../lib/audit';
import {
  badRequest,
  conflict,
  forbidden,
  idParam,
  notFound,
  parseBody,
  unauthorized,
} from '../lib/http';
import { approveCliLogin, denyCliLogin, describeCliLogin } from '../services/cli-login';
import {
  hashCredential,
  hashToken,
  newRecoveryCode,
  newToken,
  normalizeRecoveryCode,
  openServerSide,
  sealServerSide,
  verifyCredential,
} from '../lib/secrets';
import { clearSessionCookie, requireSession, revokeSessions } from '../lib/sessions';
import { deleteUser } from '../services/admin';
import { verifySecondFactor } from '../lib/totp';
import {
  addPasskey,
  assertionOptions,
  listPasskeys,
  registrationOptions,
  removePasskey,
  verifyPasskeyUse,
} from '../services/passkeys';
import { listWatches } from '../services/watches';
import { toAccount } from './auth';

const MAX_TOKENS = 25;
const DAY = 24 * 60 * 60_000;
/** How long a master-password unlock survives page reloads before the password is needed again. */
export const UNLOCK_TTL_MS = 10 * 60_000;

function toTokenInfo(row: typeof schema.apiTokens.$inferSelect): ApiTokenInfo {
  return {
    id: row.id,
    name: row.name,
    scopes: row.scopes,
    createdAt: row.createdAt.toISOString(),
    lastUsedAt: row.lastUsedAt?.toISOString() ?? null,
    expiresAt: row.expiresAt?.toISOString() ?? null,
  };
}

export function accountRoutes(deps: Deps) {
  const { db, config, limiter, unlocks } = deps;
  const app = new Hono<AppEnv>();
  app.use('*', requireSession(deps));

  // Approving a `crypwt login`: only a dashboard session, which holds the unlocked key, can.
  function dashboardOnly(via: string) {
    if (via !== 'web') throw forbidden('approve CLI logins in the dashboard');
  }

  app.get('/cli-login/:code', async (c) => {
    const { user, via } = c.get('auth');
    dashboardOnly(via);
    limiter.hit(`cli-login-lookup:${user.id}`, 30, 10 * 60_000);
    return c.json(await describeCliLogin(deps, c.req.param('code')));
  });

  app.post('/cli-login/:code/approve', async (c) => {
    const { user, via, ip } = c.get('auth');
    dashboardOnly(via);
    const body = await parseBody(c, cliLoginApproveRequest);
    await approveCliLogin(deps, c.req.param('code'), user, body.sealedAccountKey, ip);
    return c.body(null, 204);
  });

  app.post('/cli-login/:code/deny', async (c) => {
    dashboardOnly(c.get('auth').via);
    await denyCliLogin(deps, c.req.param('code'));
    return c.body(null, 204);
  });

  /** Sensitive changes re-check the password-derived key even inside a valid session. */
  async function reauthenticate(user: UserRow, authKey: string, ip: string): Promise<void> {
    limiter.hit(`reauth:${user.id}:${ip}`, 10, 15 * 60_000);
    if (!(await verifyCredential(authKey, user.authHash))) {
      throw unauthorized('password is incorrect', 'invalid_credentials');
    }
  }

  app.get('/', (c) => c.json(toAccount(c.get('auth').user)));

  app.patch('/', async (c) => {
    const auth = c.get('auth');
    const body = await parseBody(c, updateAccountRequest);
    const [updated] = await db
      .update(schema.users)
      .set({ confirmAgentShares: body.confirmAgentShares })
      .where(eq(schema.users.id, auth.user.id))
      .returning();
    await audit(db, auth, {
      action: 'account.settings',
      target: `confirmAgentShares=${body.confirmAgentShares}`,
    });
    return c.json(toAccount(updated as UserRow));
  });

  app.post('/delete', async (c) => {
    const auth = c.get('auth');
    const body = await parseBody(c, deleteAccountRequest);
    await reauthenticate(auth.user, body.authKey, auth.ip);
    await deleteUser(deps, auth, auth.user.id, 'self');
    clearSessionCookie(c, config);
    return c.body(null, 204);
  });

  app.post('/password', async (c) => {
    const auth = c.get('auth');
    const body = await parseBody(c, changePasswordRequest);
    await reauthenticate(auth.user, body.currentAuthKey, auth.ip);
    const authHash = await hashCredential(body.authKey);
    await db.transaction(async (tx) => {
      await tx
        .update(schema.users)
        .set({
          authHash,
          kdfSalt: body.kdfSalt,
          kdfParams: body.kdfParams,
          wrappedAccountKey: body.wrappedAccountKey,
        })
        .where(eq(schema.users.id, auth.user.id));
      await revokeSessions(tx, auth.user.id, auth.sessionId);
      await audit(tx, auth, { action: 'account.password_change' });
    });
    return c.body(null, 204);
  });

  app.post('/recovery-key', async (c) => {
    const auth = c.get('auth');
    const body = await parseBody(c, rotateRecoveryKeyRequest);
    await reauthenticate(auth.user, body.authKey, auth.ip);
    await db
      .update(schema.users)
      .set({
        recoveryAuthHash: await hashCredential(body.recoveryAuthKey),
        recoveryWrappedAccountKey: body.recoveryWrappedAccountKey,
      })
      .where(eq(schema.users.id, auth.user.id));
    await audit(db, auth, { action: 'account.recovery_key_rotate' });
    return c.body(null, 204);
  });

  // Web unlock window. Redis holds a random key under the session id with a TTL; the browser holds
  // the account key encrypted under it. When the entry expires the browser's copy is dead.
  function webSessionId(auth: { via: 'web' | 'cli'; sessionId: string }): string {
    if (auth.via !== 'web') throw badRequest('unlock windows are for the web dashboard');
    return auth.sessionId;
  }

  app.post('/unlock', async (c) => {
    const sessionId = webSessionId(c.get('auth'));
    const key = randomBytes(32).toString('base64url');
    await unlocks.put(sessionId, sealServerSide(config.encryptionKey, key), UNLOCK_TTL_MS);
    const grant: UnlockGrant = {
      key,
      expiresAt: new Date(Date.now() + UNLOCK_TTL_MS).toISOString(),
      expiresInMs: UNLOCK_TTL_MS,
    };
    return c.json(grant);
  });

  app.get('/unlock', async (c) => {
    const entry = await unlocks.get(webSessionId(c.get('auth')));
    if (!entry) return c.json({ grant: null });
    const grant: UnlockGrant = {
      key: openServerSide(config.encryptionKey, entry.sealedKey),
      expiresAt: new Date(Date.now() + entry.ttlMs).toISOString(),
      expiresInMs: entry.ttlMs,
    };
    return c.json({ grant });
  });

  app.delete('/unlock', async (c) => {
    await unlocks.delete(webSessionId(c.get('auth')));
    return c.body(null, 204);
  });

  // Passkeys: another way to log in and unlock, next to the master password.
  app.get('/passkeys', async (c) =>
    c.json({ passkeys: await listPasskeys(db, c.get('auth').user.id) }),
  );

  app.post('/passkeys/options', async (c) => {
    const auth = c.get('auth');
    webSessionId(auth);
    return c.json(await registrationOptions(deps, auth.user));
  });

  app.post('/passkeys', async (c) => {
    const auth = c.get('auth');
    webSessionId(auth);
    const body = await parseBody(c, addPasskeyRequest);
    // A stolen session must not be able to add a lasting way in.
    await reauthenticate(auth.user, body.authKey, auth.ip);
    return c.json(await addPasskey(deps, auth, body), 201);
  });

  app.delete('/passkeys/:id', async (c) => {
    await removePasskey(deps, c.get('auth'), idParam(c, 'id'));
    return c.body(null, 204);
  });

  app.post('/passkeys/unlock/options', async (c) => {
    const auth = c.get('auth');
    webSessionId(auth);
    return c.json(await assertionOptions(deps, auth.user.id));
  });

  /** Hands the passkey's copy of the account key back once the passkey has signed. */
  app.post('/passkeys/unlock', async (c) => {
    const auth = c.get('auth');
    webSessionId(auth);
    limiter.hit(`passkey-unlock:${auth.user.id}`, 20, 15 * 60_000);
    const body = await parseBody(c, passkeyAssertionRequest);
    const { passkey } = await verifyPasskeyUse(
      deps,
      body.challengeId,
      body.credential,
      auth.user.id,
    );
    const unlock: PasskeyUnlock = {
      credentialId: passkey.credentialId,
      wrappedAccountKey: passkey.wrappedAccountKey,
    };
    return c.json(unlock);
  });

  app.get('/watches', async (c) =>
    c.json({ watches: await listWatches(db, c.get('auth').user.id) }),
  );

  app.get('/sessions', async (c) => {
    const auth = c.get('auth');
    const rows = await db
      .select()
      .from(schema.sessions)
      .where(
        and(
          eq(schema.sessions.userId, auth.user.id),
          inArray(schema.sessions.kind, ['web', 'cli']),
          gt(schema.sessions.expiresAt, new Date()),
        ),
      )
      .orderBy(desc(schema.sessions.lastUsedAt));
    const sessions: SessionInfo[] = rows.map((row) => ({
      id: row.id,
      kind: row.kind as 'web' | 'cli',
      current: row.id === auth.sessionId,
      ip: row.ip,
      userAgent: row.userAgent,
      createdAt: row.createdAt.toISOString(),
      lastUsedAt: row.lastUsedAt.toISOString(),
      expiresAt: row.expiresAt.toISOString(),
    }));
    return c.json({ sessions });
  });

  app.delete('/sessions/:id', async (c) => {
    const auth = c.get('auth');
    const removed = await db
      .delete(schema.sessions)
      .where(
        and(eq(schema.sessions.id, idParam(c, 'id')), eq(schema.sessions.userId, auth.user.id)),
      )
      .returning({ id: schema.sessions.id });
    if (removed.length === 0) throw notFound();
    return c.body(null, 204);
  });

  app.post('/totp/setup', async (c) => {
    const auth = c.get('auth');
    if (auth.user.totpEnabled) throw conflict('two-factor is already enabled', 'totp_enabled');
    const secret = generateTotpSecret();
    await db
      .update(schema.users)
      .set({ totpSecretEnc: sealServerSide(config.encryptionKey, secret) })
      .where(eq(schema.users.id, auth.user.id));
    return c.json({ secret, uri: totpUri(secret, auth.user.email, 'crypwt') });
  });

  app.post('/totp/enable', async (c) => {
    const auth = c.get('auth');
    const body = await parseBody(c, totpEnableRequest);
    if (auth.user.totpEnabled) throw conflict('two-factor is already enabled', 'totp_enabled');
    if (!auth.user.totpSecretEnc) throw badRequest('start setup first', 'totp_not_started');
    limiter.hit(`totp:${auth.user.id}`, 10, 15 * 60_000);

    const secret = parseTotp(openServerSide(config.encryptionKey, auth.user.totpSecretEnc));
    const counter = verifyTotp(secret, body.code);
    if (counter === null) throw badRequest('code is incorrect', 'invalid_totp');

    const recoveryCodes = Array.from({ length: 10 }, newRecoveryCode);
    await db.transaction(async (tx) => {
      await tx
        .update(schema.users)
        .set({ totpEnabled: true, totpLastCounter: counter })
        .where(eq(schema.users.id, auth.user.id));
      await tx.delete(schema.recoveryCodes).where(eq(schema.recoveryCodes.userId, auth.user.id));
      await tx.insert(schema.recoveryCodes).values(
        recoveryCodes.map((code) => ({
          userId: auth.user.id,
          codeHash: hashToken(normalizeRecoveryCode(code)),
        })),
      );
      await revokeSessions(tx, auth.user.id, auth.sessionId);
      await audit(tx, auth, { action: 'account.totp_enable' });
    });
    return c.json({ recoveryCodes });
  });

  app.post('/totp/disable', async (c) => {
    const auth = c.get('auth');
    const body = await parseBody(c, totpDisableRequest);
    if (!auth.user.totpEnabled) throw conflict('two-factor is not enabled', 'totp_disabled');
    await reauthenticate(auth.user, body.authKey, auth.ip);
    if (!(await verifySecondFactor(deps, auth.user, body.code))) {
      throw unauthorized('two-factor code is incorrect', 'invalid_totp');
    }
    await db.transaction(async (tx) => {
      await tx
        .update(schema.users)
        .set({ totpEnabled: false, totpSecretEnc: null, totpLastCounter: 0 })
        .where(eq(schema.users.id, auth.user.id));
      await tx.delete(schema.recoveryCodes).where(eq(schema.recoveryCodes.userId, auth.user.id));
      await audit(tx, auth, { action: 'account.totp_disable' });
    });
    return c.body(null, 204);
  });

  app.get('/tokens', async (c) => {
    const rows = await db
      .select()
      .from(schema.apiTokens)
      .where(eq(schema.apiTokens.userId, c.get('auth').user.id))
      .orderBy(desc(schema.apiTokens.createdAt));
    return c.json({ tokens: rows.map(toTokenInfo) });
  });

  app.post('/tokens', async (c) => {
    const auth = c.get('auth');
    const body = await parseBody(c, createTokenRequest);
    const existing = await db
      .select({ id: schema.apiTokens.id })
      .from(schema.apiTokens)
      .where(eq(schema.apiTokens.userId, auth.user.id));
    if (existing.length >= MAX_TOKENS) throw conflict('token limit reached, revoke one first');

    const { token, hash } = newToken('api');
    const [row] = await db
      .insert(schema.apiTokens)
      .values({
        userId: auth.user.id,
        name: body.name,
        tokenHash: hash,
        scopes: ['mcp'],
        expiresAt: body.expiresInDays ? new Date(Date.now() + body.expiresInDays * DAY) : null,
      })
      .returning();
    await audit(db, auth, { action: 'token.create', target: body.name });
    return c.json({ token, info: toTokenInfo(row!) }, 201);
  });

  app.delete('/tokens/:id', async (c) => {
    const auth = c.get('auth');
    const removed = await db
      .delete(schema.apiTokens)
      .where(
        and(eq(schema.apiTokens.id, idParam(c, 'id')), eq(schema.apiTokens.userId, auth.user.id)),
      )
      .returning({ name: schema.apiTokens.name });
    if (removed.length === 0) throw notFound();
    await audit(db, auth, { action: 'token.revoke', target: removed[0]!.name });
    return c.body(null, 204);
  });

  return app;
}
