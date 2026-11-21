import { ApiError, type OrgTemplate } from '@crypwt/shared';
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

const database: OrgTemplate = {
  id: 'database',
  name: 'Database',
  fields: [
    { key: 'host', label: 'Host', sensitive: false, required: true },
    { key: 'password', label: 'Password', sensitive: true, required: true },
  ],
};
const vpn: OrgTemplate = {
  id: 'vpn',
  name: 'VPN profile',
  fields: [{ key: 'config', label: 'Config', sensitive: true, multiline: true, required: true }],
};

describe('org secret templates', () => {
  let alice: TestUser;
  let bob: TestUser;
  let carol: TestUser;
  let orgId: string;

  beforeEach(async () => {
    alice = await h.signUp('alice@example.com');
    bob = await h.signUpInvited(alice, 'bob@example.com');
    carol = await h.signUpInvited(alice, 'carol@example.com');
    orgId = (await alice.api.orgs.create({ name: 'Acme' })).id;
    await alice.api.orgs.addMember(orgId, { email: bob.email, role: 'member' });
  });

  it('start empty, are set by owners and read by members', async () => {
    expect((await bob.api.orgs.templates(orgId)).templates).toEqual([]);
    const saved = await alice.api.orgs.setTemplates(orgId, [database, vpn]);
    expect(saved.templates.map((t) => t.id)).toEqual(['database', 'vpn']);
    expect((await bob.api.orgs.templates(orgId)).templates).toEqual([database, vpn]);

    await alice.api.orgs.setTemplates(orgId, [vpn]);
    expect((await bob.api.orgs.templates(orgId)).templates).toEqual([vpn]);
  });

  it('cannot be changed by members or seen by outsiders', async () => {
    expect((await failure(bob.api.orgs.setTemplates(orgId, [database]))).status).toBe(403);
    expect((await failure(carol.api.orgs.templates(orgId))).status).toBe(404);
    expect((await failure(carol.api.orgs.setTemplates(orgId, [database]))).status).toBe(404);
  });

  it('are validated', async () => {
    const duplicateIds = await failure(alice.api.orgs.setTemplates(orgId, [database, database]));
    expect(duplicateIds.status).toBe(400);
    const duplicateKeys = await failure(
      alice.api.orgs.setTemplates(orgId, [
        { ...database, fields: [database.fields[0]!, database.fields[0]!] },
      ]),
    );
    expect(duplicateKeys.status).toBe(400);
    const badId = await failure(
      alice.api.orgs.setTemplates(orgId, [{ ...database, id: 'Bad Id' }]),
    );
    expect(badId.status).toBe(400);
    const noFields = await failure(
      alice.api.orgs.setTemplates(orgId, [{ ...database, fields: [] }]),
    );
    expect(noFields.status).toBe(400);
    expect((await alice.api.orgs.templates(orgId)).templates).toEqual([]);
  });

  it('are audited', async () => {
    await alice.api.orgs.setTemplates(orgId, [database, vpn]);
    expect((await alice.api.orgs.audit(orgId)).entries[0]).toMatchObject({
      action: 'org.templates',
      target: '2 templates',
    });
  });

  it('can type secrets, and a deleted template leaves them free-form', async () => {
    await alice.api.orgs.setTemplates(orgId, [database]);
    const { templates } = await alice.api.orgs.templates(orgId);
    const project = await alice.vault.createProject(orgId, 'backend');

    await expect(
      alice.vault.createSecret(
        project,
        { label: 'db', type: 'tpl:database', payload: { fields: { host: 'db.internal' } } },
        { templates },
      ),
    ).rejects.toThrow('Password is required');
    const created = await alice.vault.createSecret(
      project,
      {
        label: 'db',
        type: 'tpl:database',
        payload: { fields: { host: 'db.internal', password: 'hunter2' } },
      },
      { templates },
    );
    expect(created.type).toBe('tpl:database');

    await alice.api.orgs.setTemplates(orgId, []);
    const read = await alice.vault.readSecret(project, created.id);
    await alice.vault.updateSecret(
      project,
      read,
      { payload: { fields: { ...read.payload.fields, note: 'moved' } } },
      { templates: [] },
    );
    expect((await alice.vault.readSecret(project, created.id)).payload.fields.note).toBe('moved');
  });

  it('work in a personal vault too', async () => {
    const personal = (await alice.api.orgs.list()).orgs.find((o) => o.personal)!;
    await alice.api.orgs.setTemplates(personal.id, [vpn]);
    expect((await alice.api.orgs.templates(personal.id)).templates).toEqual([vpn]);
  });
});
