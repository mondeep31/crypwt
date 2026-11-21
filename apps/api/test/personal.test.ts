import { ApiError, PERSONAL_PROJECT_NAME } from '@crypwt/shared';
import { and, eq } from 'drizzle-orm';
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

const id = (user: TestUser) => user.vault.account.id;

async function personalOrg(user: TestUser) {
  const personal = (await user.api.orgs.list()).orgs.filter((o) => o.personal);
  expect(personal).toHaveLength(1);
  return personal[0]!;
}

async function personalOrgRows(userId: string) {
  return h.db
    .select()
    .from(schema.organizations)
    .where(
      and(eq(schema.organizations.createdBy, userId), eq(schema.organizations.personal, true)),
    );
}

describe('personal vault', () => {
  let alice: TestUser;
  let bob: TestUser;

  beforeEach(async () => {
    alice = await h.signUp('alice@example.com');
    bob = await h.signUpInvited(alice, 'bob@example.com');
  });

  it('is created at signup and listed first', async () => {
    await alice.api.orgs.create({ name: 'Acme' });
    const { orgs } = await alice.api.orgs.list();
    expect(orgs.map((o) => [o.name, o.personal])).toEqual([
      ['Personal', true],
      ['Acme', false],
    ]);
    expect(orgs[0]).toMatchObject({ role: 'owner', memberCount: 1, projectCount: 0 });
    expect(await personalOrgRows(id(bob))).toHaveLength(1);
  });

  it('is created on first listing for accounts that predate it', async () => {
    const before = await personalOrg(alice);
    // An older account has no personal org yet.
    await h.db.delete(schema.organizations).where(eq(schema.organizations.id, before.id));
    expect(await personalOrgRows(id(alice))).toEqual([]);

    const created = await personalOrg(alice);
    expect(created).toMatchObject({ name: 'Personal', role: 'owner', personal: true });
    expect(created.id).not.toBe(before.id);
    // Listing again does not make another one.
    await Promise.all([alice.api.orgs.list(), alice.api.orgs.list()]);
    expect(await personalOrgRows(id(alice))).toHaveLength(1);
  });

  it('restores a missing owner membership', async () => {
    const org = await personalOrg(alice);
    await h.db.delete(schema.orgMembers).where(eq(schema.orgMembers.orgId, org.id));
    expect(await personalOrg(alice)).toMatchObject({ id: org.id, role: 'owner' });
  });

  it('gets exactly one project from the client, which holds its key', async () => {
    const project = await alice.vault.ensurePersonalProject();
    expect(project).toMatchObject({ name: PERSONAL_PROJECT_NAME, role: 'owner', personal: true });
    expect(await alice.vault.ensurePersonalProject()).toBeNull();
    const org = await personalOrg(alice);
    expect(org.projectCount).toBe(1);

    const secret = await alice.vault.createSecret(project!, {
      label: 'bank',
      type: 'note',
      payload: { fields: { content: 'pin 1234' } },
    });
    const listed = await alice.api.projects.get(project!.id);
    expect(listed.personal).toBe(true);
    expect((await alice.vault.readSecret(listed, secret.id)).payload.fields.content).toBe(
      'pin 1234',
    );
    // Projects elsewhere are not personal.
    const acme = await alice.api.orgs.create({ name: 'Acme' });
    expect((await alice.vault.createProject(acme.id, 'work')).personal).toBe(false);
  });

  it('cannot be shared, renamed or deleted', async () => {
    const project = (await alice.vault.ensurePersonalProject())!;
    const org = await personalOrg(alice);
    for (const attempt of [
      alice.api.orgs.addMember(org.id, { email: bob.email, role: 'member' }),
      alice.api.orgs.addMember(org.id, { email: 'new@example.com', role: 'owner' }),
      alice.api.orgs.setMemberRole(org.id, id(alice), 'member'),
      alice.api.members.share(project.id, { email: bob.email, role: 'viewer' }),
      alice.api.members.share(project.id, { email: 'new@example.com', role: 'viewer' }),
      alice.api.orgs.update(org.id, { name: 'Mine' }),
      alice.api.orgs.remove(org.id),
    ]) {
      expect(await failure(attempt)).toMatchObject({ status: 403, code: 'personal_vault' });
    }
    const { token } = await alice.api.account.createToken({ name: 'agent' });
    const viaAgent = await h.callTool(token, 'share_project', {
      project: project.id,
      email: bob.email,
    });
    expect(viaAgent).toMatchObject({ isError: true, text: 'a personal vault cannot be shared' });
    expect((await alice.api.members.list(project.id)).members).toHaveLength(1);
    expect(await bob.api.orgs.list()).toMatchObject({
      orgs: [{ personal: true, name: 'Personal' }],
    });
  });

  it('still allows one-time share links and more projects', async () => {
    const project = (await alice.vault.ensurePersonalProject())!;
    const secret = await alice.vault.createSecret(project, {
      label: 'wifi',
      type: 'note',
      payload: { fields: { content: 'guest' } },
    });
    expect((await alice.vault.shareSecret(project, secret.id, 1)).link).toContain('#');
    await alice.vault.createProject(project.orgId, 'taxes');
    expect((await personalOrg(alice)).projectCount).toBe(2);
  });

  it('is deleted with the account', async () => {
    await bob.vault.ensurePersonalProject();
    const org = await personalOrg(bob);
    await alice.api.admin.deleteUser(id(bob));
    const left = await h.db
      .select()
      .from(schema.organizations)
      .where(eq(schema.organizations.id, org.id));
    expect(left).toEqual([]);
    const projects = await h.db
      .select()
      .from(schema.projects)
      .where(eq(schema.projects.orgId, org.id));
    expect(projects).toEqual([]);
  });
});
