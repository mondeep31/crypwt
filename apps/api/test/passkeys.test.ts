import {
  PASSKEY_PRF_SALT,
  randomBytes,
  toBase64Url,
  unwrapAccountKeyWithPasskey,
  wrapAccountKeyWithPasskey,
} from '@crypwt/crypto';
import { eq } from 'drizzle-orm';
import { ApiError, createApiClient, Vault, type ApiClient } from '@crypwt/shared';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { schema } from '../src/db';
import { SoftPasskey } from './authenticator';
import { createHarness, WEB_ORIGIN, type Harness, type TestUser } from './harness';

let h: Harness;
beforeEach(async () => {
  h = await createHarness();
});
afterEach(async () => {
  await h.close();
});

async function failure(promise: Promise<unknown>): Promise<ApiError> {
  try {
    await promise;
  } catch (error) {
    if (error instanceof ApiError) return error;
    throw error;
  }
  throw new Error('expected the request to fail');
}

/** An API client that behaves like the dashboard: cookie session, dashboard origin. */
function browser(): ApiClient & { cookie: () => string | undefined } {
  let cookie: string | undefined;
  const client = createApiClient({
    baseUrl: 'http://api.test',
    token: () => undefined,
    fetch: (async (input: string | URL | Request, init?: RequestInit) => {
      const headers = new Headers(init?.headers);
      headers.set('origin', WEB_ORIGIN);
      if (cookie) headers.set('cookie', cookie);
      const response = await h.app.request(input as string, { ...init, headers });
      const set = response.headers.get('set-cookie');
      if (set) cookie = set.split(';')[0];
      return response;
    }) as typeof fetch,
  });
  return Object.assign(client, { cookie: () => cookie });
}

async function webSession(user: TestUser) {
  const web = browser();
  await web.auth.login({ email: user.email, authKey: user.keys.authKey, client: 'web' });
  return web;
}

/** Adds a passkey the way the settings page does, and returns it. */
async function addPasskey(user: TestUser, web: ApiClient, name = 'MacBook') {
  const passkey = new SoftPasskey({ origin: WEB_ORIGIN });
  const options = await web.account.passkeyRegistrationOptions();
  const credential = passkey.create(options);
  await web.account.addPasskey({
    challengeId: options.challengeId,
    authKey: user.keys.authKey,
    name,
    credential,
    wrappedAccountKey: wrapAccountKeyWithPasskey(
      user.keys.accountKey,
      passkey.prf(PASSKEY_PRF_SALT),
      credential.id,
    ),
  });
  return passkey;
}

describe('passkeys', () => {
  let alice: TestUser;
  beforeEach(async () => {
    alice = await h.signUp('alice@example.com');
  });

  it('logs in and unlocks with a passkey alone, without the password', async () => {
    const org = await alice.api.orgs.create({ name: 'Acme' });
    const project = await alice.vault.createProject(org.id, 'backend');
    const secret = await alice.vault.createSecret(project, {
      label: 'db',
      type: 'note',
      payload: { fields: { content: 'hunter2' } },
    });
    const passkey = await addPasskey(alice, await webSession(alice));
    expect((await (await webSession(alice)).account.passkeys()).passkeys).toMatchObject([
      { name: 'MacBook', backedUp: true, lastUsedAt: null },
    ]);

    // A fresh browser: no email, no password.
    const web = browser();
    const options = await web.auth.passkeyOptions();
    expect(options.allowCredentials).toEqual([]);
    const login = await web.auth.passkeyLogin(options.challengeId, passkey.get(options));
    expect(login.account.email).toBe(alice.email);
    expect(web.cookie()).toMatch(/^__Host-crypwt=/);

    const accountKey = unwrapAccountKeyWithPasskey(
      passkey.prf(PASSKEY_PRF_SALT),
      login.passkey.wrappedAccountKey,
      login.passkey.credentialId,
    );
    const vault = Vault.fromAccountKey(web, login.account, accountKey);
    const opened = await vault.readSecret(await web.projects.get(project.id), secret.id);
    expect(opened.payload.fields).toEqual({ content: 'hunter2' });
  });

  it('unlocks a signed-in session with one of its own passkeys', async () => {
    const web = await webSession(alice);
    const passkey = await addPasskey(alice, web);
    const options = await web.account.passkeyUnlockOptions();
    expect(options.allowCredentials.map((c) => c.id)).toEqual([passkey.id]);
    const unlock = await web.account.passkeyUnlock(options.challengeId, passkey.get(options));
    expect(
      unwrapAccountKeyWithPasskey(
        passkey.prf(PASSKEY_PRF_SALT),
        unlock.wrappedAccountKey,
        unlock.credentialId,
      ),
    ).toEqual(alice.keys.accountKey);

    // Someone else's passkey cannot unlock this account.
    const bob = await h.signUpInvited(alice, 'bob@example.com');
    const bobs = await addPasskey(bob, await webSession(bob));
    const again = await web.account.passkeyUnlockOptions();
    expect(
      await failure(web.account.passkeyUnlock(again.challengeId, bobs.get(again))),
    ).toMatchObject({
      status: 401,
      code: 'passkey_invalid',
    });
  });

  it('checks the master password before adding a passkey', async () => {
    const web = await webSession(alice);
    const passkey = new SoftPasskey({ origin: WEB_ORIGIN });
    const options = await web.account.passkeyRegistrationOptions();
    const attempt = web.account.addPasskey({
      challengeId: options.challengeId,
      authKey: toBase64Url(randomBytes(32)),
      name: 'stolen session',
      credential: passkey.create(options),
      wrappedAccountKey: 'v1.AAAA',
    });
    expect(await failure(attempt)).toMatchObject({ status: 401, code: 'invalid_credentials' });
    expect((await web.account.passkeys()).passkeys).toEqual([]);
  });

  it('only adds passkeys from the dashboard, never from the CLI', async () => {
    expect((await failure(alice.api.account.passkeyRegistrationOptions())).status).toBe(400);
  });

  it('refuses replays, foreign origins and passkeys without user verification', async () => {
    const passkey = await addPasskey(alice, await webSession(alice));
    const web = browser();

    // Each challenge answers one response only.
    const options = await web.auth.passkeyOptions();
    const response = passkey.get(options);
    await web.auth.passkeyLogin(options.challengeId, response);
    expect(await failure(web.auth.passkeyLogin(options.challengeId, response))).toMatchObject({
      code: 'challenge_expired',
    });

    // A response made for another site (a phishing page) is rejected.
    const phished = await web.auth.passkeyOptions();
    expect(
      await failure(
        web.auth.passkeyLogin(
          phished.challengeId,
          passkey.get(phished, { origin: 'https://vault.test.evil.example' }),
        ),
      ),
    ).toMatchObject({ status: 401, code: 'passkey_invalid' });

    // A claimed owner that does not match the record is rejected.
    const spoofed = await web.auth.passkeyOptions();
    expect(
      await failure(
        web.auth.passkeyLogin(spoofed.challengeId, passkey.get(spoofed, { userHandle: 'AAAA' })),
      ),
    ).toMatchObject({ status: 401, code: 'passkey_invalid' });

    // Registration needs Touch ID or a PIN, not just a tap.
    const tapOnly = new SoftPasskey({ origin: WEB_ORIGIN, skipUserVerification: true });
    const session = await webSession(alice);
    const reg = await session.account.passkeyRegistrationOptions();
    expect(
      await failure(
        session.account.addPasskey({
          challengeId: reg.challengeId,
          authKey: alice.keys.authKey,
          name: 'tap',
          credential: tapOnly.create(reg),
          wrappedAccountKey: wrapAccountKeyWithPasskey(
            alice.keys.accountKey,
            tapOnly.prf(PASSKEY_PRF_SALT),
            tapOnly.id,
          ),
        }),
      ),
    ).toMatchObject({ status: 400, code: 'passkey_invalid' });
  });

  it('skips the two-factor code, since the passkey is already two factors', async () => {
    const passkey = await addPasskey(alice, await webSession(alice));
    await h.db
      .update(schema.users)
      .set({ totpEnabled: true })
      .where(eq(schema.users.id, alice.vault.account.id));
    const login = { email: alice.email, authKey: alice.keys.authKey, client: 'web' as const };
    expect(await failure(browser().auth.login(login))).toMatchObject({ code: 'totp_required' });

    const web = browser();
    const options = await web.auth.passkeyOptions();
    const { account } = await web.auth.passkeyLogin(options.challengeId, passkey.get(options));
    expect(account.email).toBe(alice.email);
  });

  it('stops working once removed, and records adds and removals', async () => {
    const web = await webSession(alice);
    const passkey = await addPasskey(alice, web, 'Old phone');
    const [info] = (await web.account.passkeys()).passkeys;
    await web.account.removePasskey(info!.id);

    const fresh = browser();
    const options = await fresh.auth.passkeyOptions();
    expect(
      await failure(fresh.auth.passkeyLogin(options.challengeId, passkey.get(options))),
    ).toMatchObject({
      status: 401,
      code: 'passkey_invalid',
    });
    expect(await failure(web.account.passkeyUnlockOptions())).toMatchObject({ status: 404 });

    const actions = (await h.db.select().from(schema.auditLog)).map(
      (e) => `${e.action}:${e.target}`,
    );
    expect(actions).toEqual(
      expect.arrayContaining(['passkey.add:Old phone', 'passkey.remove:Old phone']),
    );
  });

  it('does not register the same passkey twice', async () => {
    const web = await webSession(alice);
    const passkey = await addPasskey(alice, web);
    const options = await web.account.passkeyRegistrationOptions();
    expect(options.excludeCredentials.map((c) => c.id)).toEqual([passkey.id]);
    expect(
      await failure(
        web.account.addPasskey({
          challengeId: options.challengeId,
          authKey: alice.keys.authKey,
          name: 'again',
          credential: passkey.create(options),
          wrappedAccountKey: wrapAccountKeyWithPasskey(
            alice.keys.accountKey,
            passkey.prf(PASSKEY_PRF_SALT),
            passkey.id,
          ),
        }),
      ),
    ).toMatchObject({ status: 409, code: 'passkey_exists' });
  });
});
