import { ApiError, openShare, parseShareLink, type Project } from '@crypwt/shared';
import { eq } from 'drizzle-orm';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { schema } from '../src/db';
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

const LOGIN = { username: 'deploy', password: 'S3cr3t-value-do-not-leak' };

describe('one-time share links', () => {
  let alice: TestUser;
  let project: Project;
  let secretId: string;

  beforeEach(async () => {
    alice = await h.signUp('alice@example.com');
    const org = await alice.api.orgs.create({ name: 'Acme' });
    project = await alice.vault.createProject(org.id, 'backend');
    secretId = (
      await alice.vault.createSecret(project, {
        label: 'db-root',
        type: 'login',
        payload: { fields: LOGIN },
      })
    ).id;
  });

  it('opens once for anyone with the link, and the server never holds the key', async () => {
    const { link, expiresAt } = await alice.vault.shareSecret(project, secretId, 24);
    expect(link.startsWith(`${WEB_ORIGIN}/s/`)).toBe(true);
    const { id, key } = parseShareLink(link);
    expect(new Date(expiresAt).getTime() - Date.now()).toBeGreaterThan(23 * 60 * 60_000);

    // The stored ciphertext does not contain the value or the key.
    const [stored] = await h.db.select().from(schema.secretShares);
    expect(stored!.ciphertext).not.toContain(LOGIN.password);
    expect(JSON.stringify(stored)).not.toContain(key);

    const stranger = h.client();
    expect(await stranger.shares.status(id)).toMatchObject({ sharedBy: alice.email });
    expect(await openShare(stranger, id, key)).toEqual({
      label: 'db-root',
      type: 'login',
      payload: { fields: LOGIN },
    });

    // Used up: both checking and opening now say it is gone.
    expect(await failure(stranger.shares.status(id))).toMatchObject({ status: 410 });
    expect(await failure(stranger.shares.open(id))).toMatchObject({
      status: 410,
      code: 'share_gone',
    });
    expect(await h.db.select().from(schema.secretShares)).toEqual([]);

    const audit = await h.db.select().from(schema.auditLog);
    expect(audit.find((e) => e.action === 'share.create')).toMatchObject({
      actorId: alice.vault.account.id,
      target: 'db-root for 24h',
    });
    expect(audit.find((e) => e.action === 'share.open')).toMatchObject({
      actorId: null,
      via: 'link',
      projectId: project.id,
      target: 'db-root',
    });
  });

  it('stops working when expired or revoked, and only its creator can revoke it', async () => {
    const expiring = parseShareLink((await alice.vault.shareSecret(project, secretId, 1)).link);
    await h.db
      .update(schema.secretShares)
      .set({ expiresAt: new Date(Date.now() - 1000) })
      .where(eq(schema.secretShares.id, expiring.id));
    expect((await failure(h.client().shares.open(expiring.id))).status).toBe(410);

    const revoked = parseShareLink((await alice.vault.shareSecret(project, secretId, 168)).link);
    const bob = await h.signUpInvited(alice, 'bob@example.com');
    expect((await failure(bob.api.shares.revoke(revoked.id))).status).toBe(404);
    expect((await alice.api.shares.mine()).shares.map((s) => s.id)).toEqual([revoked.id]);
    await alice.api.shares.revoke(revoked.id);
    expect((await failure(h.client().shares.open(revoked.id))).status).toBe(410);
    expect((await alice.api.shares.mine()).shares).toEqual([]);
  });

  it('needs read access to the secret to create a link', async () => {
    const bob = await h.signUpInvited(alice, 'bob@example.com');
    const attempt = (user: TestUser) =>
      user.api.shares.create(project.id, {
        id: crypto.randomUUID(),
        secretId,
        ciphertext: 'v1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        expiresInHours: 1,
      });
    expect((await failure(attempt(bob))).status).toBe(404);

    // Awaiting the key: cannot read, so cannot share.
    await alice.api.members.share(project.id, { email: bob.email, role: 'viewer' });
    expect(await failure(attempt(bob))).toMatchObject({ status: 403, code: 'pending_key' });

    // A viewer holding the key can.
    await alice.vault.fulfilKeyRequests();
    const bobProject = await bob.api.projects.get(project.id);
    const { link } = await bob.vault.shareSecret(bobProject, secretId, 1);
    expect(link).toContain('/s/');

    // A secret from another project is refused.
    const other = await alice.vault.createProject(project.orgId, 'other');
    expect(
      (
        await failure(
          alice.api.shares.create(other.id, {
            id: crypto.randomUUID(),
            secretId,
            ciphertext: 'v1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
            expiresInHours: 1,
          }),
        )
      ).status,
    ).toBe(404);
  });

  it('dies with its secret, and with its creator leaving the project', async () => {
    const first = parseShareLink((await alice.vault.shareSecret(project, secretId, 24)).link);
    await alice.api.secrets.remove(project.id, secretId);
    expect((await failure(h.client().shares.status(first.id))).status).toBe(410);

    const bob = await h.signUpInvited(alice, 'bob@example.com');
    const kept = await alice.vault.createSecret(project, {
      label: 'api',
      type: 'note',
      payload: { fields: { content: 'x' } },
    });
    await alice.api.members.share(project.id, { email: bob.email, role: 'viewer' });
    await alice.vault.fulfilKeyRequests();
    const bobs = parseShareLink(
      (await bob.vault.shareSecret(await bob.api.projects.get(project.id), kept.id, 24)).link,
    );
    const alices = parseShareLink((await alice.vault.shareSecret(project, kept.id, 24)).link);
    await alice.api.members.remove(project.id, bob.vault.account.id);

    expect((await failure(h.client().shares.status(bobs.id))).status).toBe(410);
    expect((await h.client().shares.status(alices.id)).sharedBy).toBe(alice.email);
  });

  it('rejects links that are not links', () => {
    expect(() => parseShareLink('https://vault.test/s/not-an-id#abc')).toThrow();
    expect(() => parseShareLink(`https://vault.test/s/${crypto.randomUUID()}`)).toThrow();
  });
});
