import { ApiError } from '@crypwt/shared';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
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
const login = (user: TestUser) =>
  h.client().auth.login({ email: user.email, authKey: user.keys.authKey, client: 'cli' });

describe('instance administration', () => {
  let admin: TestUser;
  let bob: TestUser;
  let carol: TestUser;

  beforeEach(async () => {
    admin = await h.signUp('admin@example.com');
    bob = await h.signUpInvited(admin, 'bob@example.com');
    carol = await h.signUpInvited(admin, 'carol@example.com');
  });

  it('lists users for admins only', async () => {
    const { users } = await admin.api.admin.users();
    expect(users.map((u) => u.email)).toEqual([
      'admin@example.com',
      'bob@example.com',
      'carol@example.com',
    ]);
    expect(users[0]).toMatchObject({ isAdmin: true, disabledAt: null, soleKeyedOwnerOf: [] });
    expect(users[1]!.lastActiveAt).not.toBeNull();

    for (const attempt of [
      bob.api.admin.users(),
      bob.api.admin.disableUser(id(carol)),
      bob.api.admin.enableUser(id(carol)),
      bob.api.admin.deleteUser(id(carol)),
    ]) {
      expect((await failure(attempt)).status).toBe(403);
    }
  });

  it('disables an account everywhere and re-enables it', async () => {
    const { token: mcpToken } = await bob.api.account.createToken({ name: 'agent' });
    expect((await h.mcp(mcpToken, 'tools/list')).status).toBe(200);

    const disabled = await admin.api.admin.disableUser(id(bob));
    expect(disabled.disabledAt).not.toBeNull();

    expect((await failure(bob.api.account.get())).status).toBe(401);
    expect((await failure(login(bob))).code).toBe('account_disabled');
    expect((await h.mcp(mcpToken, 'tools/list')).status).toBe(403);

    await admin.api.admin.enableUser(id(bob));
    const session = await login(bob);
    expect(session.account.email).toBe(bob.email);
    expect((await h.mcp(mcpToken, 'tools/list')).status).toBe(200);
  });

  it('never deletes the caller through the admin route, which skips the password', async () => {
    // A stolen session alone must not be enough to delete an account.
    expect((await failure(bob.api.admin.deleteUser(id(bob)))).status).toBe(403);
    expect((await failure(admin.api.admin.deleteUser(id(admin)))).code).toBe('reauth_required');
    const emails = (await admin.api.admin.users()).users.map((u) => u.email);
    expect(emails).toContain('bob@example.com');
    expect(emails).toContain('admin@example.com');
  });

  it('does not let an admin disable or delete the last admin', async () => {
    expect((await failure(admin.api.admin.disableUser(id(admin)))).status).toBe(403);
    expect((await failure(admin.api.account.delete(admin.keys.authKey))).code).toBe(
      'admin_required',
    );
  });

  it('refuses deletion while others depend on the key, then flags rotation', async () => {
    const org = await bob.api.orgs.create({ name: 'Bobco' });
    const project = await bob.vault.createProject(org.id, 'shared');
    await bob.vault.createSecret(project, {
      label: 'db',
      type: 'note',
      payload: { fields: { content: 'hunter2' } },
    });
    await bob.api.members.share(project.id, { email: carol.email, role: 'viewer' });
    await bob.vault.maintain();

    const blocked = await failure(admin.api.admin.deleteUser(id(bob)));
    expect(blocked.code).toBe('owner_required');
    expect(blocked.message).toContain('"shared"');
    const listed = (await admin.api.admin.users()).users.find((u) => u.email === bob.email)!;
    expect(listed).toMatchObject({ soleKeyedOwnerOf: ['shared'], soleOrgOwnerOf: ['Bobco'] });

    await bob.api.members.setRole(project.id, id(carol), 'owner');
    expect((await failure(admin.api.admin.deleteUser(id(bob)))).message).toContain('"Bobco"');
    await bob.api.orgs.setMemberRole(org.id, id(carol), 'owner');

    await admin.api.admin.deleteUser(id(bob));
    expect((await failure(login(bob))).code).toBe('invalid_credentials');

    const [kept] = (await carol.api.projects.list()).projects;
    expect(kept).toMatchObject({ id: project.id, needsRotation: true });
    await carol.vault.maintain();
    const rotated = await carol.api.projects.get(project.id);
    expect(rotated).toMatchObject({ needsRotation: false, keyVersion: kept!.keyVersion + 1 });
    const [secret] = await carol.vault.readAll(rotated);
    expect(secret!.payload.fields.content).toBe('hunter2');

    // The departed person's past actions keep their email in the org log.
    const { entries } = await carol.api.orgs.audit(org.id);
    expect(entries.find((e) => e.action === 'admin.user_delete')).toMatchObject({
      actorEmail: admin.email,
      target: bob.email,
    });
    expect(entries.find((e) => e.action === 'org.create')).toMatchObject({
      actorId: null,
      actorEmail: bob.email,
    });
  });

  it('takes projects and orgs only the person belongs to with them', async () => {
    const own = await bob.api.orgs.create({ name: 'Solo' });
    await bob.vault.createProject(own.id, 'private');

    const shared = await admin.api.orgs.create({ name: 'Acme' });
    await admin.api.orgs.addMember(shared.id, { email: bob.email, role: 'member' });
    const lonely = await bob.vault.createProject(shared.id, 'bobs-notes');

    await admin.api.admin.deleteUser(id(bob));

    expect((await admin.api.orgs.list()).orgs.map((o) => o.name)).toEqual(['Personal', 'Acme']);
    expect((await failure(admin.api.projects.get(lonely.id))).status).toBe(404);
    const actions = (await admin.api.orgs.audit(shared.id)).entries.map((e) => e.action);
    // Both are written in one transaction, so their order in the log is not fixed.
    expect(actions.slice(0, 2).sort()).toEqual(['admin.user_delete', 'project.delete']);
  });

  it('lets people delete their own account with their password', async () => {
    expect((await failure(carol.api.account.delete(bob.keys.authKey))).status).toBe(401);
    await carol.api.account.delete(carol.keys.authKey);
    expect((await failure(login(carol))).code).toBe('invalid_credentials');
    expect((await admin.api.admin.users()).users.map((u) => u.email)).not.toContain(carol.email);
  });
});
