import { DEFAULT_KDF_PARAMS } from '@crypwt/crypto';
import {
  cliLoginPollRequest,
  cliLoginStartRequest,
  loginRequest,
  passkeyLoginRequest,
  preloginRequest,
  recoverCompleteRequest,
  recoverStartRequest,
  registerRequest,
  type Account,
  type AuthResponse,
  type PasskeyLoginResponse,
  type PreloginResponse,
  type RecoverStartResponse,
  type SignupMode,
} from '@crypwt/shared';
import { and, count, eq, gt, isNotNull, or, sql } from 'drizzle-orm';
import { Hono } from 'hono';
import type { AppEnv, Deps, UserRow } from '../context';
import type { Db, Tx } from '../db';
import { schema } from '../db';
import { audit } from '../lib/audit';
import { pollCliLogin, startCliLogin } from '../services/cli-login';
import { PERSONAL_ORG_NAME } from '../services/orgs';
import { conflict, forbidden, HttpError, parseBody, unauthorized } from '../lib/http';
import {
  decoySalt,
  hashCredential,
  hashToken,
  isTokenOfKind,
  verifyCredential,
  verifyDummy,
} from '../lib/secrets';
import {
  accountDisabled,
  bearerToken,
  clearSessionCookie,
  cookieName,
  createSession,
  revokeSessions,
  setSessionCookie,
} from '../lib/sessions';
import { verifySecondFactor } from '../lib/totp';
import { assertionOptions, verifyPasskeyUse } from '../services/passkeys';
import { getCookie } from 'hono/cookie';

const MAX_FAILED_LOGINS = 10;
const LOCKOUT_MS = 15 * 60_000;

export function toAccount(user: UserRow): Account {
  return {
    id: user.id,
    email: user.email,
    isAdmin: user.isAdmin,
    publicKey: user.publicKey,
    wrappedPrivateKey: user.wrappedPrivateKey,
    wrappedAccountKey: user.wrappedAccountKey,
    kdfSalt: user.kdfSalt,
    kdfParams: user.kdfParams,
    totpEnabled: user.totpEnabled,
    confirmAgentShares: user.confirmAgentShares,
    createdAt: user.createdAt.toISOString(),
  };
}

async function signupMode(db: Db | Tx, deps: Deps): Promise<SignupMode> {
  const [row] = await db.select({ n: count() }).from(schema.users);
  if (!row || row.n === 0) return 'first_user';
  return deps.config.allowOpenSignup ? 'open' : 'invite_only';
}

const invalidCredentials = () =>
  unauthorized('email or password is incorrect', 'invalid_credentials');

export function authRoutes(deps: Deps) {
  const { db, config, limiter, unlocks } = deps;
  const app = new Hono<AppEnv>();

  app.use('*', async (c, next) => {
    limiter.hit(`auth:${c.get('ip')}`, 30, 60_000);
    await next();
  });

  app.get('/signup-mode', async (c) => c.json({ mode: await signupMode(db, deps) }));

  app.post('/prelogin', async (c) => {
    const { email } = await parseBody(c, preloginRequest);
    const [user] = await db
      .select({ kdfSalt: schema.users.kdfSalt, kdfParams: schema.users.kdfParams })
      .from(schema.users)
      .where(eq(schema.users.email, email))
      .limit(1);
    const body: PreloginResponse = user ?? {
      kdfSalt: decoySalt(config.encryptionKey, email),
      kdfParams: DEFAULT_KDF_PARAMS,
    };
    return c.json(body);
  });

  app.post('/register', async (c) => {
    const body = await parseBody(c, registerRequest);
    const [authHash, recoveryAuthHash] = await Promise.all([
      hashCredential(body.authKey),
      hashCredential(body.recoveryAuthKey),
    ]);

    const { user, token } = await db.transaction(async (tx) => {
      // Serialises registrations so exactly one account can become the first admin.
      await tx.execute(sql`select pg_advisory_xact_lock(727001)`);
      const mode = await signupMode(tx, deps);

      // An invite token proves the registrant received the link sent to this address.
      let invited = false;
      if (body.inviteToken && isTokenOfKind(body.inviteToken, 'invite')) {
        const [invite] = await tx
          .select({ email: schema.invites.email })
          .from(schema.invites)
          .where(
            and(
              eq(schema.invites.tokenHash, hashToken(body.inviteToken)),
              gt(schema.invites.expiresAt, new Date()),
            ),
          )
          .limit(1);
        invited = invite?.email === body.email;
      }
      if (mode === 'invite_only' && !invited) {
        throw forbidden('registration requires a valid invite for this email', 'invite_required');
      }

      const [existing] = await tx
        .select({ id: schema.users.id })
        .from(schema.users)
        .where(eq(schema.users.email, body.email))
        .limit(1);
      if (existing) throw conflict('an account with this email already exists', 'email_taken');

      const [created] = await tx
        .insert(schema.users)
        .values({
          email: body.email,
          authHash,
          kdfSalt: body.kdfSalt,
          kdfParams: body.kdfParams,
          wrappedAccountKey: body.wrappedAccountKey,
          recoveryAuthHash,
          recoveryWrappedAccountKey: body.recoveryWrappedAccountKey,
          publicKey: body.publicKey,
          wrappedPrivateKey: body.wrappedPrivateKey,
          isAdmin: mode === 'first_user',
        })
        .returning();
      const user = created as UserRow;

      // Every account starts with a personal vault: an org only they will ever be in.
      // Its project and key are created by the client, which holds the keys.
      const [personal] = await tx
        .insert(schema.organizations)
        .values({ name: PERSONAL_ORG_NAME, personal: true, createdBy: user.id })
        .returning({ id: schema.organizations.id });
      await tx
        .insert(schema.orgMembers)
        .values({ orgId: personal!.id, userId: user.id, role: 'owner' });

      if (invited) {
        // Every pending grant for this address becomes a membership: org invites join
        // the org, project invites join the project (awaiting its key) and its org.
        const grants = await tx
          .select()
          .from(schema.invites)
          .where(
            and(
              eq(schema.invites.email, body.email),
              or(isNotNull(schema.invites.projectId), isNotNull(schema.invites.orgId)),
            ),
          );
        for (const grant of grants) {
          if (grant.expiresAt <= new Date()) continue;
          if (grant.orgId) {
            const role = grant.orgRole ?? 'member';
            const insert = tx
              .insert(schema.orgMembers)
              .values({ orgId: grant.orgId, userId: user.id, role });
            // An owner grant wins over a member grant for the same org.
            await (role === 'owner'
              ? insert.onConflictDoUpdate({
                  target: [schema.orgMembers.orgId, schema.orgMembers.userId],
                  set: { role: 'owner' },
                })
              : insert.onConflictDoNothing());
          }
          if (!grant.projectId) continue;
          await tx
            .insert(schema.projectMembers)
            .values({
              projectId: grant.projectId,
              userId: user.id,
              role: grant.role,
              status: 'pending_key',
              grantedBy: grant.invitedBy,
              grantedVia: grant.via,
            })
            .onConflictDoNothing();
        }
        await tx.delete(schema.invites).where(eq(schema.invites.email, body.email));
      }

      const token = await createSession(tx, user.id, body.client, {
        ip: c.get('ip'),
        userAgent: c.req.header('user-agent') ?? null,
      });
      await audit(tx, { user, via: body.client, ip: c.get('ip') }, { action: 'account.register' });
      return { user, token };
    });

    const response: AuthResponse = { account: toAccount(user) };
    if (body.client === 'cli') response.token = token;
    else setSessionCookie(c, config, token);
    return c.json(response, 201);
  });

  // `crypwt login` approved in the dashboard; see services/cli-login.ts.
  app.post('/cli-login', async (c) => {
    limiter.hit(`cli-login:${c.get('ip')}`, 10, 10 * 60_000);
    const body = await parseBody(c, cliLoginStartRequest);
    return c.json(await startCliLogin(deps, { ...body, ip: c.get('ip') }), 201);
  });

  app.post('/cli-login/poll', async (c) => {
    limiter.hit(`cli-login-poll:${c.get('ip')}`, 120, 60_000);
    const body = await parseBody(c, cliLoginPollRequest);
    return c.json(await pollCliLogin(deps, body.code, body.pollSecret));
  });

  app.post('/login', async (c) => {
    const body = await parseBody(c, loginRequest);
    const [found] = await db
      .select()
      .from(schema.users)
      .where(eq(schema.users.email, body.email))
      .limit(1);
    const user = found as UserRow | undefined;
    if (!user) {
      await verifyDummy(body.authKey);
      throw invalidCredentials();
    }
    if (user.lockedUntil && user.lockedUntil > new Date()) {
      throw new HttpError(429, 'account_locked', 'too many failed attempts, try again later');
    }

    const fail = async (error: HttpError) => {
      const attempts = user.failedLogins + 1;
      const locked = attempts >= MAX_FAILED_LOGINS;
      await db
        .update(schema.users)
        .set({
          failedLogins: locked ? 0 : attempts,
          lockedUntil: locked ? new Date(Date.now() + LOCKOUT_MS) : null,
        })
        .where(eq(schema.users.id, user.id));
      return error;
    };

    if (!(await verifyCredential(body.authKey, user.authHash)))
      throw await fail(invalidCredentials());

    if (user.totpEnabled) {
      if (!body.totpCode) throw unauthorized('two-factor code required', 'totp_required');
      if (!(await verifySecondFactor(deps, user, body.totpCode))) {
        throw await fail(unauthorized('two-factor code is incorrect', 'invalid_totp'));
      }
    }

    if (user.disabledAt) throw accountDisabled();

    if (user.failedLogins > 0 || user.lockedUntil) {
      await db
        .update(schema.users)
        .set({ failedLogins: 0, lockedUntil: null })
        .where(eq(schema.users.id, user.id));
    }
    const token = await createSession(db, user.id, body.client, {
      ip: c.get('ip'),
      userAgent: c.req.header('user-agent') ?? null,
    });
    await audit(db, { user, via: body.client, ip: c.get('ip') }, { action: 'account.login' });

    const response: AuthResponse = { account: toAccount(user) };
    if (body.client === 'cli') response.token = token;
    else setSessionCookie(c, config, token);
    return c.json(response);
  });

  // Passkey login: the person picks a passkey, so no email is needed. A passkey proves both
  // the device and the person (Touch ID, PIN), so it stands in for the password and 2FA code.
  app.post('/passkey/options', async (c) => c.json(await assertionOptions(deps, null)));

  app.post('/passkey/login', async (c) => {
    const body = await parseBody(c, passkeyLoginRequest);
    const { passkey, user } = await verifyPasskeyUse(deps, body.challengeId, body.credential, null);
    if (user.disabledAt) throw accountDisabled();
    const token = await createSession(db, user.id, 'web', {
      ip: c.get('ip'),
      userAgent: c.req.header('user-agent') ?? null,
    });
    await audit(
      db,
      { user, via: 'web', ip: c.get('ip') },
      { action: 'account.login', target: `passkey ${passkey.name}` },
    );
    setSessionCookie(c, config, token);
    const response: PasskeyLoginResponse = {
      account: toAccount(user),
      passkey: { credentialId: passkey.credentialId, wrappedAccountKey: passkey.wrappedAccountKey },
    };
    return c.json(response);
  });

  app.post('/logout', async (c) => {
    const token = bearerToken(c) ?? getCookie(c, cookieName(config));
    if (token) {
      const ended = await db
        .delete(schema.sessions)
        .where(eq(schema.sessions.tokenHash, hashToken(token)))
        .returning({ id: schema.sessions.id });
      for (const { id } of ended) await unlocks.delete(id);
    }
    clearSessionCookie(c, config);
    return c.body(null, 204);
  });

  // Forgotten master password: the recovery key issued at signup unwraps the account key.
  app.post('/recover/start', async (c) => {
    limiter.hit(`recover:${c.get('ip')}`, 5, 15 * 60_000);
    const body = await parseBody(c, recoverStartRequest);
    const [found] = await db
      .select()
      .from(schema.users)
      .where(eq(schema.users.email, body.email))
      .limit(1);
    const user = found as UserRow | undefined;
    const ok = user
      ? await verifyCredential(body.recoveryAuthKey, user.recoveryAuthHash)
      : await verifyDummy(body.recoveryAuthKey);
    if (!user || !ok)
      throw unauthorized('email or recovery key is incorrect', 'invalid_credentials');
    if (user.disabledAt) throw accountDisabled();

    const recoveryToken = await createSession(db, user.id, 'recovery', {
      ip: c.get('ip'),
      userAgent: c.req.header('user-agent') ?? null,
    });
    const response: RecoverStartResponse = {
      recoveryToken,
      recoveryWrappedAccountKey: user.recoveryWrappedAccountKey,
    };
    return c.json(response);
  });

  app.post('/recover/complete', async (c) => {
    const body = await parseBody(c, recoverCompleteRequest);
    const [authHash, recoveryAuthHash] = await Promise.all([
      hashCredential(body.authKey),
      hashCredential(body.recoveryAuthKey),
    ]);
    await db.transaction(async (tx) => {
      const [session] = await tx
        .delete(schema.sessions)
        .where(
          and(
            eq(schema.sessions.tokenHash, hashToken(body.recoveryToken)),
            eq(schema.sessions.kind, 'recovery'),
            gt(schema.sessions.expiresAt, new Date()),
          ),
        )
        .returning({ userId: schema.sessions.userId });
      if (!session) throw unauthorized('recovery session expired, start again', 'session_expired');

      const [updated] = await tx
        .update(schema.users)
        .set({
          authHash,
          kdfSalt: body.kdfSalt,
          kdfParams: body.kdfParams,
          wrappedAccountKey: body.wrappedAccountKey,
          // The used recovery key is retired; the client shows the user a fresh one.
          recoveryAuthHash,
          recoveryWrappedAccountKey: body.recoveryWrappedAccountKey,
          failedLogins: 0,
          lockedUntil: null,
        })
        .where(eq(schema.users.id, session.userId))
        .returning();
      await revokeSessions(tx, session.userId);
      await audit(
        tx,
        { user: updated as UserRow, via: 'web', ip: c.get('ip') },
        { action: 'account.recover' },
      );
    });
    return c.body(null, 204);
  });

  return app;
}
