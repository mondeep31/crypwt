import { utf8Encode } from '@crypwt/crypto';
import { openExport, exportItems, sealExport } from '@crypwt/shared';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { schema } from '../src/db';
import { createHarness, FAST_KDF, type Harness } from './harness';

let h: Harness;
beforeEach(async () => {
  h = await createHarness();
});
afterEach(async () => {
  await h.close();
});

describe('export and import', () => {
  it('round-trips secrets, tags and attachments through an encrypted export', async () => {
    const alice = await h.signUp('alice@example.com');
    const org = await alice.api.orgs.create({ name: 'Acme' });
    const source = await alice.vault.createProject(org.id, 'backend', 'the api');
    const db = await alice.vault.createSecret(source, {
      label: 'db',
      type: 'login',
      payload: {
        fields: { username: 'app', password: 'hunter2', url: 'postgres://db' },
        notes: 'primary',
        tags: ['prod', 'postgres'],
        rotateAfterDays: 90,
      },
    });
    await alice.vault.createSecret(source, {
      label: 'env',
      type: 'env',
      payload: { fields: { API_KEY: 'k', DEBUG: '0' } },
    });
    const fileBytes = new Uint8Array([0, 1, 2, 3, 254, 255]);
    await alice.vault.addAttachment(source, db.id, {
      name: 'ca.pem',
      type: 'application/x-pem-file',
      bytes: fileBytes,
    });

    const data = await alice.vault.exportProjects([source]);
    expect(data.projects[0]).toMatchObject({ name: 'backend', description: 'the api' });
    const file = JSON.stringify(await sealExport(data, 'export passphrase', FAST_KDF));
    expect(file).not.toContain('hunter2');
    const actions = (await h.db.select().from(schema.auditLog)).map((e) => e.action);
    expect(actions).toContain('secret.read_many');

    const items = exportItems(await openExport(file, 'export passphrase'));
    const target = await alice.vault.createProject(org.id, 'restored');
    // An existing label is kept apart rather than overwritten.
    await alice.vault.createSecret(target, {
      label: 'env',
      type: 'note',
      payload: { fields: { content: 'already here' } },
    });
    const progress: number[] = [];
    const result = await alice.vault.importItems(target, items, (done) => progress.push(done));
    expect(result).toEqual({ created: 2, skipped: [] });
    expect(progress).toEqual([1, 2]);

    const before = await alice.vault.readAll(source);
    const after = await alice.vault.readAll(target);
    const byLabel = (label: string, list: typeof after) => list.find((s) => s.label === label)!;
    expect(byLabel('db', after).payload).toEqual(byLabel('db', before).payload);
    expect(byLabel('env (2)', after).payload).toEqual(byLabel('env', before).payload);

    const restored = byLabel('db', after);
    const [attachment] = await alice.vault.listAttachments(target, restored.id);
    const read = await alice.vault.readAttachment(target, restored.id, attachment!.id);
    expect(read).toEqual({ name: 'ca.pem', type: 'application/x-pem-file', bytes: fileBytes });
  });

  it('reports items that cannot be created and carries on', async () => {
    const alice = await h.signUp('alice@example.com');
    const org = await alice.api.orgs.create({ name: 'Acme' });
    const project = await alice.vault.createProject(org.id, 'p');
    const result = await alice.vault.importItems(project, [
      { label: 'empty note', type: 'note', payload: { fields: {} } },
      { label: 'ok', type: 'note', payload: { fields: { content: 'x' } } },
      {
        label: 'big file',
        type: 'note',
        payload: { fields: { content: 'y' } },
        attachments: [{ name: 'huge', type: '', bytes: utf8Encode('z'.repeat(6 * 1024 * 1024)) }],
      },
    ]);
    expect(result.created).toBe(2);
    expect(result.skipped).toEqual([
      { label: 'empty note', reason: 'Content is required' },
      { label: 'big file', reason: expect.stringMatching(/file "huge" not attached/) },
    ]);
  });
});
