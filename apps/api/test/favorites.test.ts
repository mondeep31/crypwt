import { ApiError, type Project } from '@crypwt/shared';
import { eq } from 'drizzle-orm';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { schema } from '../src/db';
import { createHarness, type Harness, type TestUser } from './harness';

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

const starred = async (user: TestUser, project: Project) =>
  (await user.api.secrets.list(project.id)).secrets.filter((s) => s.favorite).map((s) => s.label);

describe('favourites', () => {
  let alice: TestUser;
  let bob: TestUser;
  let project: Project;
  let dbId: string;
  let apiId: string;

  beforeEach(async () => {
    alice = await h.signUp('alice@example.com');
    bob = await h.signUpInvited(alice, 'bob@example.com');
    const org = await alice.api.orgs.create({ name: 'Acme' });
    project = await alice.vault.createProject(org.id, 'backend');
    dbId = (
      await alice.vault.createSecret(project, {
        label: 'db',
        type: 'env',
        payload: { fields: { URL: 'postgres://x' } },
      })
    ).id;
    apiId = (
      await alice.vault.createSecret(project, {
        label: 'api',
        type: 'api_key',
        payload: { fields: { key: 'k' } },
      })
    ).id;
  });

  it('are per user and idempotent', async () => {
    await alice.api.members.share(project.id, { email: bob.email, role: 'viewer' });
    expect(await starred(alice, project)).toEqual([]);

    await alice.api.secrets.favorite(project.id, dbId);
    await alice.api.secrets.favorite(project.id, dbId);
    await bob.api.secrets.favorite(project.id, apiId);

    expect(await starred(alice, project)).toEqual(['db']);
    expect(await starred(bob, project)).toEqual(['api']);
    const listed = await alice.api.secrets.list(project.id);
    expect(listed.secrets.find((s) => s.label === 'api')).toMatchObject({ favorite: false });

    await alice.api.secrets.unfavorite(project.id, dbId);
    await alice.api.secrets.unfavorite(project.id, dbId);
    expect(await starred(alice, project)).toEqual([]);
    expect(await starred(bob, project)).toEqual(['api']);
  });

  it('come back with the values listing too', async () => {
    await alice.api.secrets.favorite(project.id, apiId);
    const all = await alice.vault.readAll(project);
    expect(all.map((s) => [s.label, s.favorite])).toEqual([
      ['api', true],
      ['db', false],
    ]);
  });

  it('need membership and a secret in that project', async () => {
    expect((await failure(bob.api.secrets.favorite(project.id, dbId))).status).toBe(404);
    expect((await failure(bob.api.secrets.unfavorite(project.id, dbId))).status).toBe(404);

    const other = await alice.vault.createProject(project.orgId, 'other');
    expect((await failure(alice.api.secrets.favorite(other.id, dbId))).status).toBe(404);
    expect(
      (await failure(alice.api.secrets.favorite(project.id, crypto.randomUUID()))).status,
    ).toBe(404);
  });

  it('go away with the secret', async () => {
    await alice.api.secrets.favorite(project.id, dbId);
    await alice.api.secrets.remove(project.id, dbId);
    const rows = await h.db
      .select()
      .from(schema.favorites)
      .where(eq(schema.favorites.secretId, dbId));
    expect(rows).toEqual([]);
  });
});

describe('tags', () => {
  it('are encrypted with the payload and never stored in the clear', async () => {
    const alice = await h.signUp('alice@example.com');
    const org = await alice.api.orgs.create({ name: 'Acme' });
    const project = await alice.vault.createProject(org.id, 'backend');
    const tag = 'zebra-tag-visible-check';
    const created = await alice.vault.createSecret(project, {
      label: 'db',
      type: 'env',
      payload: { fields: { URL: 'postgres://x' }, tags: [tag, ` ${tag.toUpperCase()} `, 'prod'] },
    });

    const rows = await h.db
      .select()
      .from(schema.secretVersions)
      .where(eq(schema.secretVersions.secretId, created.id));
    expect(rows).toHaveLength(1);
    expect(JSON.stringify(rows)).not.toContain(tag);
    const secretRows = await h.db
      .select()
      .from(schema.secrets)
      .where(eq(schema.secrets.id, created.id));
    expect(JSON.stringify(secretRows)).not.toContain(tag);

    const read = await alice.vault.readSecret(project, created.id);
    expect(read.payload.tags).toEqual([tag, 'prod']);
  });
});
