import {
  decryptSecret,
  derivePasswordKeys,
  deriveRecoveryKeys,
  enrollPassword,
  enrollRecovery,
  parseTotp,
  totp,
  unwrapAccountKeyWithRecovery,
  unwrapProjectKey,
} from '@crypwt/crypto';
import { ApiError, PendingKeyError, Vault } from '@crypwt/shared';
import { eq } from 'drizzle-orm';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { schema } from '../src/db';
import { RateLimiter } from '../src/lib/rate-limit';
import {
  createHarness,
  FAST_KDF,
  PASSWORD,
  WEB_ORIGIN,
  type Harness,
  type TestUser,
} from './harness';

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

const LOGIN = { username: 'svc-admin-user', password: 'S3cr3t-value-do-not-leak' };

/** Each test user gets one personal org, created on first use. */
const orgs = new WeakMap<TestUser, string>();
async function orgOf(user: TestUser): Promise<string> {
  let orgId = orgs.get(user);
  if (!orgId) {
    orgId = (await user.api.orgs.create({ name: `${user.email.split('@')[0]}-org` })).id;
    orgs.set(user, orgId);
  }
  return orgId;
}

async function newProject(owner: TestUser, name: string) {
  return owner.vault.createProject(await orgOf(owner), name);
}

async function projectWithSecret(owner: TestUser, name = 'backend') {
  const project = await newProject(owner, name);
  const secret = await owner.vault.createSecret(project, {
    label: 'db-root',
    type: 'login',
    payload: { fields: LOGIN },
  });
  return { project, secret };
}

async function reload(user: TestUser, projectId: string) {
  return user.api.projects.get(projectId);
}

describe('signup policy', () => {
  it('makes the first account the admin and closes registration after it', async () => {
    expect((await h.client().auth.signupMode()).mode).toBe('first_user');
    const alice = await h.signUp('alice@example.com');
    expect(alice.vault.account.isAdmin).toBe(true);
    expect((await h.client().auth.signupMode()).mode).toBe('invite_only');

    const refused = await failure(h.signUp('mallory@example.com'));
    expect(refused).toMatchObject({ status: 403, code: 'invite_required' });
  });

  it('binds an invite to the invited address', async () => {
    const alice = await h.signUp('alice@example.com');
    const { inviteUrl } = await alice.api.admin.invite('bob@example.com');
    const token = new URL(inviteUrl!).searchParams.get('invite')!;

    expect(await failure(h.signUp('mallory@example.com', token))).toMatchObject({
      code: 'invite_required',
    });
    const bob = await h.signUp('bob@example.com', token);
    expect(bob.vault.account.isAdmin).toBe(false);
    // Single use.
    expect((await failure(h.signUp('bob@example.com', token))).status).toBe(403);
  });

  it('allows anyone when open signup is enabled', async () => {
    await h.close();
    h = await createHarness({ allowOpenSignup: true });
    await h.signUp('alice@example.com');
    const bob = await h.signUp('bob@example.com');
    expect(bob.vault.account.isAdmin).toBe(false);
    expect(await failure(h.signUp('bob@example.com'))).toMatchObject({
      status: 409,
      code: 'email_taken',
    });
  });

  it('drops a stale invite once its address is shared with directly', async () => {
    await h.close();
    h = await createHarness({ allowOpenSignup: true });
    const alice = await h.signUp('alice@example.com');
    const { project } = await projectWithSecret(alice);
    const invited = await alice.api.members.share(project.id, {
      email: 'bob@example.com',
      role: 'viewer',
    });
    expect(invited.outcome).toBe('invited');
    const { invites } = await alice.api.members.list(project.id);
    expect(new Date(invites[0]!.expiresAt).getTime()).toBeGreaterThan(Date.now());

    // Bob signs up without the link, so the invite is never redeemed.
    const bob = await h.signUp('bob@example.com');
    expect((await alice.api.members.list(project.id)).invites).toHaveLength(1);
    await alice.api.members.share(project.id, { email: bob.email, role: 'viewer' });
    const after = await alice.api.members.list(project.id);
    expect(after.invites).toEqual([]);
    expect(after.members.map((m) => m.email)).toContain(bob.email);
  });

  it('only lets the instance admin issue instance invites', async () => {
    const alice = await h.signUp('alice@example.com');
    const bob = await h.signUpInvited(alice, 'bob@example.com');
    expect((await failure(bob.api.admin.invite('carol@example.com'))).status).toBe(403);
  });
});

describe('login', () => {
  it('accepts the right key and rejects the wrong one identically for unknown accounts', async () => {
    const alice = await h.signUp('alice@example.com');
    const api = h.client();
    const { kdfSalt, kdfParams } = await api.auth.prelogin('alice@example.com');
    const { authKey } = await derivePasswordKeys(PASSWORD, kdfSalt, kdfParams);
    const session = await api.auth.login({ email: 'Alice@Example.com', authKey, client: 'cli' });
    expect(session.token).toMatch(/^cws_/);
    expect(session.account.id).toBe(alice.vault.account.id);

    const wrong = await derivePasswordKeys('not the password', kdfSalt, kdfParams);
    const known = await failure(
      api.auth.login({ email: 'alice@example.com', authKey: wrong.authKey, client: 'cli' }),
    );
    const unknown = await failure(
      api.auth.login({ email: 'nobody@example.com', authKey: wrong.authKey, client: 'cli' }),
    );
    expect(known).toMatchObject({ status: 401, code: 'invalid_credentials' });
    expect({ status: unknown.status, code: unknown.code, message: unknown.message }).toEqual({
      status: known.status,
      code: known.code,
      message: known.message,
    });
  });

  it('returns stable decoy parameters for unknown emails', async () => {
    const first = await h.client().auth.prelogin('ghost@example.com');
    const second = await h.client().auth.prelogin('ghost@example.com');
    expect(first).toEqual(second);
    expect(first.kdfSalt).not.toEqual(
      (await h.client().auth.prelogin('other@example.com')).kdfSalt,
    );
  });

  it('locks the account after repeated failures', async () => {
    const alice = await h.signUp('alice@example.com');
    const wrong = (await derivePasswordKeys('wrong', alice.keys.kdfSalt, FAST_KDF)).authKey;
    for (let i = 0; i < 10; i++) {
      await failure(h.client().auth.login({ email: alice.email, authKey: wrong, client: 'cli' }));
    }
    const locked = await failure(
      h.client().auth.login({ email: alice.email, authKey: alice.keys.authKey, client: 'cli' }),
    );
    expect(locked).toMatchObject({ status: 429, code: 'account_locked' });
  });

  it('rate limits the auth endpoints per address', async () => {
    await h.close();
    h = await createHarness({}, new RateLimiter());
    let last = 200;
    for (let i = 0; i < 31; i++) {
      last = (await h.request('/v1/auth/signup-mode')).status;
    }
    expect(last).toBe(429);
  });

  it('stores only hashes of credentials and tokens', async () => {
    const alice = await h.signUp('alice@example.com');
    const [user] = await h.db.select().from(schema.users);
    expect(user!.authHash).toMatch(/^\$argon2id\$/);
    expect(user!.authHash).not.toContain(alice.keys.authKey);
    const [session] = await h.db.select().from(schema.sessions);
    expect(session!.tokenHash).not.toEqual(alice.token);
    expect(JSON.stringify(user)).not.toContain(alice.keys.recoveryKey);
  });

  it('ends the session on logout', async () => {
    const alice = await h.signUp('alice@example.com');
    await alice.api.auth.logout();
    expect((await failure(alice.api.account.get())).status).toBe(401);
  });
});

describe('browser sessions', () => {
  async function webLogin() {
    const alice = await h.signUp('alice@example.com');
    const response = await h.request('/v1/auth/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: WEB_ORIGIN },
      body: JSON.stringify({ email: alice.email, authKey: alice.keys.authKey, client: 'web' }),
    });
    const setCookie = response.headers.get('set-cookie')!;
    return { response, setCookie, cookie: setCookie.split(';')[0]! };
  }

  it('issues a host-locked, script-inaccessible cookie and no token in the body', async () => {
    const { response, setCookie } = await webLogin();
    expect(setCookie).toMatch(/^__Host-crypwt=cws_/);
    expect(setCookie).toMatch(/HttpOnly/i);
    expect(setCookie).toMatch(/Secure/i);
    expect(setCookie).toMatch(/SameSite=Strict/i);
    expect(((await response.json()) as { token?: string }).token).toBeUndefined();
  });

  it('requires the dashboard origin on state-changing cookie requests', async () => {
    const { cookie } = await webLogin();
    const patch = (headers: Record<string, string>) =>
      h.request('/v1/account', {
        method: 'PATCH',
        headers: { 'content-type': 'application/json', cookie, ...headers },
        body: JSON.stringify({ confirmAgentShares: true }),
      });
    expect((await patch({})).status).toBe(403);
    expect((await patch({ origin: 'https://evil.test' })).status).toBe(403);
    expect((await patch({ origin: WEB_ORIGIN })).status).toBe(200);
    expect((await h.request('/v1/account', { headers: { cookie } })).status).toBe(200);
  });

  it('never caches responses and sends no CORS headers', async () => {
    const { cookie } = await webLogin();
    const response = await h.request('/v1/account', {
      headers: { cookie, origin: 'https://evil.test' },
    });
    expect(response.headers.get('cache-control')).toBe('no-store');
    expect(response.headers.get('access-control-allow-origin')).toBeNull();
  });
  it('keeps an unlock window for ten minutes, then forgets its key', async () => {
    const { cookie } = await webLogin();
    const call = (method: string) =>
      h.request('/v1/account/unlock', { method, headers: { cookie, origin: WEB_ORIGIN } });
    type Grant = { key: string; expiresInMs: number } | null;
    const current = async () => ((await (await call('GET')).json()) as { grant: Grant }).grant;

    expect(await current()).toBeNull();

    const created = (await (await call('POST')).json()) as NonNullable<Grant>;
    expect(created.expiresInMs).toBe(10 * 60_000);
    expect((await current())!.key).toBe(created.key);

    // A new unlock replaces the key, so a copy stored under the old one is dead.
    const renewed = (await (await call('POST')).json()) as NonNullable<Grant>;
    expect(renewed.key).not.toBe(created.key);

    h.advanceUnlockClock(9 * 60_000);
    expect((await current())!.expiresInMs).toBeLessThanOrEqual(60_000);
    h.advanceUnlockClock(60_000);
    expect(await current()).toBeNull();

    await call('POST');
    expect((await call('DELETE')).status).toBe(204);
    expect(await current()).toBeNull();
  });

  it('ends the unlock window on logout', async () => {
    const { cookie } = await webLogin();
    const headers = { cookie, origin: WEB_ORIGIN };
    await h.request('/v1/account/unlock', { method: 'POST', headers });
    const [session] = await h.db
      .select()
      .from(schema.sessions)
      .where(eq(schema.sessions.kind, 'web'));
    expect(await h.unlocks.get(session!.id)).not.toBeNull();
    await h.request('/v1/auth/logout', { method: 'POST', headers });
    expect(await h.unlocks.get(session!.id)).toBeNull();
  });

  it('offers unlock windows to browser sessions only', async () => {
    const alice = await h.signUp('alice@example.com');
    expect((await failure(alice.api.account.createUnlockGrant())).status).toBe(400);
  });
});

describe('secrets', () => {
  it('stores ciphertext only and round-trips through the owning client', async () => {
    const alice = await h.signUp('alice@example.com');
    const { project, secret } = await projectWithSecret(alice);

    const read = await alice.vault.readSecret(project, secret.id);
    expect(read.payload.fields).toEqual(LOGIN);

    const dump = JSON.stringify([
      await h.db.select().from(schema.secrets),
      await h.db.select().from(schema.secretVersions),
      await h.db.select().from(schema.projectMembers),
      await h.db.select().from(schema.auditLog),
    ]);
    expect(dump).not.toContain(LOGIN.password);
    expect(dump).not.toContain(LOGIN.username);
    expect(dump).toContain('db-root');
  });

  it('keeps history and detects concurrent edits', async () => {
    const alice = await h.signUp('alice@example.com');
    const { project, secret } = await projectWithSecret(alice);
    const updated = await alice.vault.updateSecret(project, secret, {
      payload: { fields: { ...LOGIN, password: 'second' } },
    });
    expect(updated.version).toBe(2);

    // A second writer still holding version 1 must not overwrite version 2.
    const stale = await failure(
      alice.vault.updateSecret(project, secret, {
        payload: { fields: { ...LOGIN, password: 'third' } },
      }),
    );
    expect(stale).toMatchObject({ status: 409, code: 'version_conflict' });

    expect((await alice.vault.readSecret(project, secret.id)).payload.fields.password).toBe(
      'second',
    );
    expect((await alice.vault.readSecret(project, secret.id, 1)).payload.fields.password).toBe(
      LOGIN.password,
    );
    expect(
      (await alice.api.secrets.versions(project.id, secret.id)).versions.map((v) => v.version),
    ).toEqual([2, 1]);
  });

  it('rejects duplicate labels, plaintext bodies and malformed ids', async () => {
    const alice = await h.signUp('alice@example.com');
    const { project } = await projectWithSecret(alice);
    const duplicate = await failure(
      alice.vault.createSecret(project, {
        label: 'db-root',
        type: 'login',
        payload: { fields: LOGIN },
      }),
    );
    expect(duplicate).toMatchObject({ status: 409, code: 'label_taken' });

    const plaintext = await failure(
      alice.api.secrets.create(project.id, {
        id: crypto.randomUUID(),
        label: 'raw',
        type: 'note',
        keyVersion: 1,
        ciphertext: 'this is not encrypted',
      }),
    );
    expect(plaintext).toMatchObject({ status: 400, code: 'validation_error' });

    expect((await failure(alice.api.projects.get("x' or 1=1--"))).status).toBe(404);
  });

  it('validates typed payloads on the client before encrypting', async () => {
    const alice = await h.signUp('alice@example.com');
    const project = await newProject(alice, 'p');
    await expect(
      alice.vault.createSecret(project, {
        label: 'k',
        type: 'ssh_key',
        payload: { fields: { passphrase: 'x' } },
      }),
    ).rejects.toThrow(/Private key is required/);
    await expect(
      alice.vault.createSecret(project, {
        label: 'k',
        type: 'login',
        payload: { fields: { password: 'x', extra: 'y' } },
      }),
    ).rejects.toThrow(/unknown field/);
  });

  it('records reads and writes in the audit log', async () => {
    const alice = await h.signUp('alice@example.com');
    const { project, secret } = await projectWithSecret(alice);
    await alice.vault.readSecret(project, secret.id);
    const actions = (
      await alice.api.orgs.audit(project.orgId, { projectId: project.id })
    ).entries.map((e) => e.action);
    expect(actions).toEqual(
      expect.arrayContaining(['project.create', 'secret.create', 'secret.read']),
    );
  });
});

describe('authorization', () => {
  let alice: TestUser;
  let bob: TestUser;
  let carol: TestUser;
  let projectId: string;
  let secretId: string;

  /** Shares, then runs the owner's client so the key is handed over. */
  async function grant(user: TestUser, role: 'owner' | 'editor' | 'viewer') {
    await alice.api.members.share(projectId, { email: user.email, role });
    await alice.vault.fulfilKeyRequests();
  }

  beforeEach(async () => {
    alice = await h.signUp('alice@example.com');
    bob = await h.signUpInvited(alice, 'bob@example.com');
    carol = await h.signUpInvited(alice, 'carol@example.com');
    const created = await projectWithSecret(alice);
    projectId = created.project.id;
    secretId = created.secret.id;
  });

  it('hides projects from non-members', async () => {
    expect((await bob.api.projects.list()).projects).toEqual([]);
    for (const attempt of [
      bob.api.projects.get(projectId),
      bob.api.secrets.list(projectId),
      bob.api.secrets.get(projectId, secretId),
      bob.api.members.list(projectId),
      bob.api.projects.rotationMaterial(projectId),
      bob.api.members.share(projectId, { email: carol.email, role: 'viewer' }),
      bob.api.projects.remove(projectId),
    ]) {
      expect((await failure(attempt)).status).toBe(404);
    }
  });

  it('lets a viewer read but not write or share', async () => {
    await grant(bob, 'viewer');
    const project = await reload(bob, projectId);
    expect((await bob.vault.readSecret(project, secretId)).payload.fields).toEqual(LOGIN);

    const denied = [
      bob.vault.createSecret(project, {
        label: 'x',
        type: 'note',
        payload: { fields: { content: 'x' } },
      }),
      bob.api.secrets.remove(projectId, secretId),
      bob.api.members.share(projectId, { email: carol.email, role: 'viewer' }),
      bob.api.projects.update(projectId, { name: 'renamed' }),
      bob.api.orgs.audit((await reload(alice, projectId)).orgId, { projectId }),
      bob.api.projects.rotationMaterial(projectId),
      bob.api.projects.remove(projectId),
    ];
    for (const attempt of denied) expect((await failure(attempt)).status).toBe(403);
  });

  it('lets an editor write secrets but not manage members', async () => {
    await grant(bob, 'editor');
    const project = await reload(bob, projectId);
    await bob.vault.createSecret(project, {
      label: 'note',
      type: 'note',
      payload: { fields: { content: 'hi' } },
    });
    expect(
      (await failure(bob.api.members.share(projectId, { email: carol.email, role: 'viewer' })))
        .status,
    ).toBe(403);
    expect((await failure(bob.api.members.remove(projectId, alice.vault.account.id))).status).toBe(
      403,
    );
  });

  it('lets a co-owner manage members but never remove the last owner', async () => {
    await grant(bob, 'owner');
    await bob.api.members.share(projectId, { email: carol.email, role: 'editor' });
    await bob.api.members.setRole(projectId, carol.vault.account.id, 'viewer');
    expect(
      (await failure(bob.api.members.setRole(projectId, bob.vault.account.id, 'viewer'))).status,
    ).toBe(400);

    // Two owners: one may step down or be removed, but not both.
    await bob.api.members.setRole(projectId, alice.vault.account.id, 'editor');
    expect(
      await failure(alice.api.members.setRole(projectId, bob.vault.account.id, 'viewer')),
    ).toMatchObject({ status: 403 });
    expect(await failure(bob.api.members.remove(projectId, bob.vault.account.id))).toMatchObject({
      status: 403,
      code: 'owner_required',
    });
    await bob.api.members.setRole(projectId, alice.vault.account.id, 'owner');
    await alice.api.members.remove(projectId, bob.vault.account.id);
    expect(
      await failure(alice.api.members.remove(projectId, alice.vault.account.id)),
    ).toMatchObject({ status: 403, code: 'owner_required' });
  });

  it('only counts owners holding the key towards the last owner', async () => {
    // Bob is made owner but his key has not been handed over yet.
    await alice.api.members.share(projectId, { email: bob.email, role: 'owner' });
    expect(
      await failure(alice.api.members.remove(projectId, alice.vault.account.id)),
    ).toMatchObject({ status: 403, code: 'owner_required' });
    expect(
      await failure(bob.api.members.setRole(projectId, alice.vault.account.id, 'editor')),
    ).toMatchObject({ status: 403, code: 'owner_required' });

    // Once Bob holds the key, Alice may go.
    await alice.vault.fulfilKeyRequests();
    await alice.api.members.remove(projectId, alice.vault.account.id);
    expect((await reload(bob, projectId)).role).toBe('owner');
  });

  it('refuses a role outside the assignable set', async () => {
    const response = await h.request(`/v1/projects/${projectId}/members`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ email: bob.email, role: 'admin' }),
    });
    expect(response.status).toBe(400);
  });

  it('rejects unauthenticated and malformed credentials', async () => {
    expect((await failure(h.client().projects.list())).status).toBe(401);
    expect((await failure(h.client('cws_not-a-real-session').projects.list())).status).toBe(401);
  });
});

describe('sharing', () => {
  it('grants access at once and delivers the key when an admin client runs', async () => {
    const alice = await h.signUp('alice@example.com');
    const bob = await h.signUpInvited(alice, 'bob@example.com');
    const { project, secret } = await projectWithSecret(alice);

    expect(
      await alice.api.members.share(project.id, { email: 'Bob@example.com', role: 'viewer' }),
    ).toMatchObject({
      outcome: 'shared',
    });

    // Bob can see what he was given, but holds no key yet.
    const pending = await reload(bob, project.id);
    expect(pending).toMatchObject({ status: 'pending_key', wrappedProjectKey: null });
    expect((await bob.api.secrets.list(project.id)).secrets.map((s) => s.label)).toEqual([
      'db-root',
    ]);
    expect(await failure(bob.api.secrets.get(project.id, secret.id))).toMatchObject({
      status: 403,
      code: 'pending_key',
    });
    expect(() => bob.vault.projectKey(pending)).toThrow(PendingKeyError);

    const { fulfilled } = await alice.vault.maintain();
    expect(fulfilled.map((r) => r.email)).toEqual(['bob@example.com']);

    const active = await reload(bob, project.id);
    expect(active.status).toBe('active');
    expect((await bob.vault.readSecret(active, secret.id)).payload.fields).toEqual(LOGIN);
    expect(
      await failure(alice.api.members.share(project.id, { email: bob.email, role: 'viewer' })),
    ).toMatchObject({
      code: 'already_member',
    });
  });

  it('turns an invite into access when the invited address registers', async () => {
    const alice = await h.signUp('alice@example.com');
    const { project, secret } = await projectWithSecret(alice);
    const share = await alice.api.members.share(project.id, {
      email: 'dave@example.com',
      role: 'editor',
    });
    expect(share.outcome).toBe('invited');
    const token = new URL(share.inviteUrl!).searchParams.get('invite')!;
    expect((await alice.api.members.list(project.id)).invites.map((i) => i.email)).toEqual([
      'dave@example.com',
    ]);

    const dave = await h.signUp('dave@example.com', token);
    expect((await reload(dave, project.id)).status).toBe('pending_key');
    await alice.vault.maintain();
    const active = await reload(dave, project.id);
    expect(active.role).toBe('editor');
    expect((await dave.vault.readSecret(active, secret.id)).payload.fields).toEqual(LOGIN);
    expect((await alice.api.members.list(project.id)).invites).toEqual([]);
  });

  it('lets an invite be cancelled before it is used', async () => {
    const alice = await h.signUp('alice@example.com');
    const { project } = await projectWithSecret(alice);
    const share = await alice.api.members.share(project.id, {
      email: 'dave@example.com',
      role: 'viewer',
    });
    const { invites } = await alice.api.members.list(project.id);
    await alice.api.members.revokeInvite(project.id, invites[0]!.id);
    const token = new URL(share.inviteUrl!).searchParams.get('invite')!;
    expect((await failure(h.signUp('dave@example.com', token))).status).toBe(403);
  });

  it('will not key a member twice or under a stale key version', async () => {
    const alice = await h.signUp('alice@example.com');
    const bob = await h.signUpInvited(alice, 'bob@example.com');
    const { project } = await projectWithSecret(alice);
    await alice.api.members.share(project.id, { email: bob.email, role: 'viewer' });
    const wrapped = (await reload(alice, project.id)).wrappedProjectKey!;

    const stale = await failure(
      alice.api.members.fulfilKey(project.id, bob.vault.account.id, wrapped, 2),
    );
    expect(stale).toMatchObject({ status: 409, code: 'stale_key_version' });
    await alice.vault.fulfilKeyRequests();
    expect(
      (await failure(alice.api.members.fulfilKey(project.id, bob.vault.account.id, wrapped, 1)))
        .status,
    ).toBe(404);
  });
});

describe('revocation', () => {
  it('rotates the project key so a removed member is cryptographically locked out', async () => {
    const alice = await h.signUp('alice@example.com');
    const bob = await h.signUpInvited(alice, 'bob@example.com');
    const carol = await h.signUpInvited(alice, 'carol@example.com');
    const { project, secret } = await projectWithSecret(alice);
    await alice.vault.updateSecret(project, secret, {
      payload: { fields: { ...LOGIN, password: 'v2' } },
    });
    await alice.api.members.share(project.id, { email: bob.email, role: 'editor' });
    await alice.api.members.share(project.id, { email: carol.email, role: 'viewer' });
    await alice.vault.maintain();

    // Bob keeps a copy of the key he legitimately held.
    const bobProject = await reload(bob, project.id);
    const bobsOldKey = unwrapProjectKey(
      bob.keys.privateKey,
      bobProject.wrappedProjectKey!,
      project.id,
      1,
    );

    await alice.api.members.remove(project.id, bob.vault.account.id);
    expect((await failure(bob.api.secrets.get(project.id, secret.id))).status).toBe(404);
    expect((await reload(alice, project.id)).needsRotation).toBe(true);

    const { rotated } = await alice.vault.maintain();
    expect(rotated.map((p) => p.keyVersion)).toEqual([2]);
    expect((await reload(alice, project.id)).needsRotation).toBe(false);

    // Even with a full copy of the database, the old key opens nothing.
    const stored = await h.db
      .select()
      .from(schema.secretVersions)
      .where(eq(schema.secretVersions.secretId, secret.id));
    expect(stored).toHaveLength(2);
    for (const row of stored) {
      const at = { projectId: project.id, secretId: secret.id, version: row.version };
      expect(() => decryptSecret(bobsOldKey, at, row.ciphertext)).toThrow();
    }

    // Everyone who remains reads both versions under the new key.
    for (const user of [alice, carol]) {
      const fresh = Vault.fromAccountKey(user.api, user.vault.account, user.keys.accountKey);
      const current = await reload(user, project.id);
      expect(current.keyVersion).toBe(2);
      expect((await fresh.readSecret(current, secret.id)).payload.fields.password).toBe('v2');
      expect((await fresh.readSecret(current, secret.id, 1)).payload.fields.password).toBe(
        LOGIN.password,
      );
    }
  });

  it('refuses a rotation that omits a member or a stored version', async () => {
    const alice = await h.signUp('alice@example.com');
    const bob = await h.signUpInvited(alice, 'bob@example.com');
    const { project } = await projectWithSecret(alice);
    await alice.api.members.share(project.id, { email: bob.email, role: 'viewer' });
    await alice.vault.maintain();
    const material = await alice.api.projects.rotationMaterial(project.id);
    const members = material.members.map((m) => ({
      userId: m.userId,
      wrappedProjectKey: project.wrappedProjectKey!,
    }));

    const missingMember = await failure(
      alice.api.projects.rotate(project.id, {
        keyVersion: 2,
        members: members.slice(0, 1),
        secrets: material.secrets,
      }),
    );
    expect(missingMember).toMatchObject({ status: 409, code: 'rotation_mismatch' });
    const missingSecret = await failure(
      alice.api.projects.rotate(project.id, { keyVersion: 2, members, secrets: [] }),
    );
    expect(missingSecret).toMatchObject({ status: 409, code: 'rotation_mismatch' });
    const wrongVersion = await failure(
      alice.api.projects.rotate(project.id, { keyVersion: 3, members, secrets: material.secrets }),
    );
    expect(wrongVersion).toMatchObject({ status: 409, code: 'stale_key_version' });
  });

  it('lets a member leave and deletes everything with the project', async () => {
    const alice = await h.signUp('alice@example.com');
    const bob = await h.signUpInvited(alice, 'bob@example.com');
    const { project } = await projectWithSecret(alice);
    await alice.api.members.share(project.id, { email: bob.email, role: 'viewer' });
    await alice.vault.maintain();
    await bob.api.members.remove(project.id, bob.vault.account.id);
    expect((await bob.api.projects.list()).projects).toEqual([]);

    await alice.api.projects.remove(project.id);
    expect(await h.db.select().from(schema.secrets)).toEqual([]);
    expect(await h.db.select().from(schema.secretVersions)).toEqual([]);
  });
});

describe('mcp', () => {
  async function setup() {
    const alice = await h.signUp('alice@example.com');
    const bob = await h.signUpInvited(alice, 'bob@example.com');
    const { project, secret } = await projectWithSecret(alice);
    const { token } = await alice.api.account.createToken({ name: 'agent' });
    return { alice, bob, project, secret, token };
  }

  it('speaks MCP and lists its tools', async () => {
    const { token } = await setup();
    const init = await h.mcp(token, 'initialize', {
      protocolVersion: '2025-06-18',
      capabilities: {},
      clientInfo: { name: 'test', version: '0' },
    });
    expect(init.status).toBe(200);
    expect(init.body.result.serverInfo.name).toBe('crypwt');
    const tools = await h.mcp(token, 'tools/list');
    expect(tools.body.result.tools.map((t: { name: string }) => t.name).sort()).toEqual([
      'list_members',
      'list_orgs',
      'list_pending_shares',
      'list_projects',
      'list_secrets',
      'revoke_access',
      'share_project',
    ]);
  });

  it('exposes labels but never values or ciphertext', async () => {
    const { token, secret, project } = await setup();
    const [stored] = await h.db
      .select()
      .from(schema.secretVersions)
      .where(eq(schema.secretVersions.secretId, secret.id));
    const outputs = [
      await h.callTool(token, 'list_projects'),
      await h.callTool(token, 'list_secrets', { project: 'Backend' }),
      await h.callTool(token, 'list_secrets', { project: project.id }),
      await h.callTool(token, 'list_members', { project: 'backend' }),
    ];
    expect(outputs[1]!.data.secrets).toEqual([
      expect.objectContaining({ label: 'db-root', type: 'login' }),
    ]);
    for (const output of outputs) {
      expect(output.isError).toBe(false);
      expect(output.raw).not.toContain(stored!.ciphertext);
      expect(output.raw).not.toContain(LOGIN.password);
      expect(output.raw).not.toContain('wrappedProjectKey');
    }
  });

  it('shares a project that the owner client then completes', async () => {
    const { alice, bob, token, project, secret } = await setup();
    const shared = await h.callTool(token, 'share_project', {
      project: 'backend',
      email: bob.email,
      role: 'viewer',
    });
    expect(shared.data).toMatchObject({ outcome: 'shared', email: bob.email, role: 'viewer' });
    expect((await h.callTool(token, 'list_pending_shares')).data).toEqual([
      expect.objectContaining({ email: bob.email, grantedVia: 'mcp' }),
    ]);
    expect((await reload(bob, project.id)).status).toBe('pending_key');

    await alice.vault.maintain();
    expect(
      (await bob.vault.readSecret(await reload(bob, project.id), secret.id)).payload.fields,
    ).toEqual(LOGIN);

    const revoked = await h.callTool(token, 'revoke_access', {
      project: 'backend',
      email: bob.email,
    });
    expect(revoked.isError).toBe(false);
    expect((await failure(bob.api.projects.get(project.id))).status).toBe(404);
    expect((await reload(alice, project.id)).needsRotation).toBe(true);
  });

  it('holds agent shares for confirmation when the account asks for it', async () => {
    const { alice, bob, token, project } = await setup();
    alice.vault.account = await alice.api.account.update({ confirmAgentShares: true });
    await h.callTool(token, 'share_project', { project: 'backend', email: bob.email });

    const held = await alice.vault.maintain();
    expect(held.fulfilled).toEqual([]);
    expect(held.awaitingConfirmation.map((r) => r.email)).toEqual([bob.email]);
    expect((await reload(bob, project.id)).status).toBe('pending_key');

    const confirmed = await alice.vault.maintain(async () => true);
    expect(confirmed.fulfilled).toHaveLength(1);
    expect((await reload(bob, project.id)).status).toBe('active');
  });

  it('confirms only the targeted grant, leaving other agent shares on hold', async () => {
    const { alice, bob, token, project } = await setup();
    alice.vault.account = await alice.api.account.update({ confirmAgentShares: true });
    await h.callTool(token, 'share_project', { project: 'backend', email: bob.email });

    // Sharing another project by hand hands over that key alone.
    const other = await alice.vault.createProject(project.orgId, 'other');
    await alice.api.members.share(other.id, { email: bob.email, role: 'viewer' });
    const { fulfilled, awaitingConfirmation } = await alice.vault.fulfilKeyRequests(
      async (request) => request.projectId === other.id && request.email === bob.email,
    );
    expect(fulfilled.map((r) => r.projectId)).toEqual([other.id]);
    expect(awaitingConfirmation.map((r) => r.projectId)).toEqual([project.id]);
    expect((await reload(bob, project.id)).status).toBe('pending_key');
    expect((await reload(bob, other.id)).status).toBe('active');
  });

  it('applies the same permissions as the rest of the API', async () => {
    const { alice, bob, project } = await setup();
    await alice.api.members.share(project.id, { email: bob.email, role: 'viewer' });
    await alice.vault.maintain();
    const { token: bobToken } = await bob.api.account.createToken({ name: 'bob-agent' });

    const denied = await h.callTool(bobToken, 'share_project', {
      project: 'backend',
      email: 'eve@example.com',
    });
    expect(denied.isError).toBe(true);
    const invalid = await h.callTool(bobToken, 'share_project', {
      project: 'backend',
      email: 'eve@example.com',
      role: 'owner',
    });
    expect(invalid.isError).toBe(true);
    const unknown = await h.callTool(bobToken, 'list_secrets', { project: 'does-not-exist' });
    expect(unknown.isError).toBe(true);
  });

  it('keeps agent tokens and sessions strictly apart', async () => {
    const { alice, token, project, secret } = await setup();
    // An agent token opens nothing but /mcp.
    for (const attempt of [
      h.client(token).projects.list(),
      h.client(token).secrets.get(project.id, secret.id),
      h.client(token).secrets.listWithValues(project.id),
      h.client(token).projects.rotationMaterial(project.id),
      h.client(token).account.get(),
    ]) {
      expect((await failure(attempt)).status).toBe(401);
    }
    // A session does not open /mcp, and neither does nothing at all.
    expect((await h.mcp(alice.token, 'tools/list')).status).toBe(401);
    expect((await h.mcp(undefined, 'tools/list')).status).toBe(401);
    expect((await h.mcp('cwt_made-up', 'tools/list')).status).toBe(401);

    const { tokens } = await alice.api.account.tokens();
    await alice.api.account.revokeToken(tokens[0]!.id);
    expect((await h.mcp(token, 'tools/list')).status).toBe(401);
  });

  it('refuses browser-originated requests', async () => {
    const { token } = await setup();
    const response = await h.request('/mcp', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${token}`,
        origin: WEB_ORIGIN,
      },
      body: '{}',
    });
    expect(response.status).toBe(403);
  });
});

describe('two-factor', () => {
  it('requires a fresh code at login and accepts each recovery code once', async () => {
    const alice = await h.signUp('alice@example.com');
    const { secret } = await alice.api.account.totpSetup();
    const seed = parseTotp(secret);
    expect((await failure(alice.api.account.totpEnable('000000'))).code).toBe('invalid_totp');
    const { recoveryCodes } = await alice.api.account.totpEnable(totp(seed));
    expect(recoveryCodes).toHaveLength(10);
    expect((await alice.api.account.get()).totpEnabled).toBe(true);

    const login = (totpCode?: string) =>
      h
        .client()
        .auth.login({ email: alice.email, authKey: alice.keys.authKey, totpCode, client: 'cli' });
    expect((await failure(login())).code).toBe('totp_required');
    expect((await failure(login('123456'))).code).toBe('invalid_totp');
    // The step used during enrolment cannot be replayed.
    expect((await failure(login(totp(seed)))).code).toBe('invalid_totp');
    expect((await login(totp(seed, Date.now() + 30_000))).token).toBeTruthy();

    expect((await login(recoveryCodes[0])).token).toBeTruthy();
    expect((await failure(login(recoveryCodes[0]))).code).toBe('invalid_totp');

    const [user] = await h.db.select().from(schema.users);
    expect(user!.totpSecretEnc).not.toContain(secret);

    await alice.api.account.totpDisable(alice.keys.authKey, recoveryCodes[1]!);
    expect((await login()).token).toBeTruthy();
  });
});

describe('password and recovery', () => {
  it('changes the password without touching stored secrets', async () => {
    const alice = await h.signUp('alice@example.com');
    const { project, secret } = await projectWithSecret(alice);
    const other = await h
      .client()
      .auth.login({ email: alice.email, authKey: alice.keys.authKey, client: 'cli' });

    const next = await enrollPassword(alice.keys.accountKey, 'a brand new passphrase', FAST_KDF);
    const wrongCurrent = await failure(
      alice.api.account.changePassword({ currentAuthKey: next.authKey, ...next }),
    );
    expect(wrongCurrent.status).toBe(401);
    await alice.api.account.changePassword({ currentAuthKey: alice.keys.authKey, ...next });

    // Other sessions are signed out; the old password no longer works.
    expect((await failure(h.client(other.token).account.get())).status).toBe(401);
    expect(
      (
        await failure(
          h.client().auth.login({ email: alice.email, authKey: alice.keys.authKey, client: 'cli' }),
        )
      ).status,
    ).toBe(401);

    const api = h.client();
    const pre = await api.auth.prelogin(alice.email);
    const { authKey } = await derivePasswordKeys(
      'a brand new passphrase',
      pre.kdfSalt,
      pre.kdfParams,
    );
    const session = await api.auth.login({ email: alice.email, authKey, client: 'cli' });
    const vault = await Vault.unlock(
      h.client(session.token),
      session.account,
      'a brand new passphrase',
    );
    expect((await vault.readSecret(project, secret.id)).payload.fields).toEqual(LOGIN);
  });

  it('recovers a forgotten password with the recovery key, which is then replaced', async () => {
    const alice = await h.signUp('alice@example.com');
    const { project, secret } = await projectWithSecret(alice);
    const api = h.client();

    const bogus = deriveRecoveryKeys(enrollRecovery(alice.keys.accountKey).recoveryKey);
    expect((await failure(api.auth.recoverStart(alice.email, bogus.recoveryAuthKey))).status).toBe(
      401,
    );

    const { recoveryAuthKey, recoveryKek } = deriveRecoveryKeys(alice.keys.recoveryKey);
    const started = await api.auth.recoverStart(alice.email, recoveryAuthKey);
    const accountKey = unwrapAccountKeyWithRecovery(recoveryKek, started.recoveryWrappedAccountKey);
    const password = await enrollPassword(accountKey, 'recovered passphrase', FAST_KDF);
    const { recoveryKey: _shown, ...recovery } = enrollRecovery(accountKey);
    await api.auth.recoverComplete({
      recoveryToken: started.recoveryToken,
      ...password,
      ...recovery,
    });

    // Old sessions, the old password, the used token and the used recovery key are all dead.
    expect((await failure(alice.api.account.get())).status).toBe(401);
    expect((await failure(api.auth.recoverStart(alice.email, recoveryAuthKey))).status).toBe(401);
    expect(
      (
        await failure(
          api.auth.recoverComplete({
            recoveryToken: started.recoveryToken,
            ...password,
            ...recovery,
          }),
        )
      ).status,
    ).toBe(401);
    expect((await failure(h.client(started.recoveryToken).account.get())).status).toBe(401);

    const session = await api.auth.login({
      email: alice.email,
      authKey: password.authKey,
      client: 'cli',
    });
    const vault = await Vault.unlock(
      h.client(session.token),
      session.account,
      'recovered passphrase',
    );
    expect((await vault.readSecret(project, secret.id)).payload.fields).toEqual(LOGIN);
  });
});
