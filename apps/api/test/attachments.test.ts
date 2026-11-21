import {
  encryptAttachment,
  encryptAttachmentMeta,
  newAttachmentKey,
  randomBytes,
  wrapAttachmentKey,
} from '@crypwt/crypto';
import {
  ApiError,
  MAX_ATTACHMENT_BYTES,
  MAX_ATTACHMENT_BYTES_PER_PROJECT,
  MAX_ATTACHMENTS_PER_SECRET,
  Vault,
  type Project,
} from '@crypwt/shared';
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

const FILE_NAME = 'prod-ca-bundle.pem';
const bytes = (n: number) => {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i += 1) out[i] = (i * 31 + 7) & 0xff;
  return out;
};

/** Stores rows straight into the table, to reach limits without uploading megabytes. */
async function fillRows(project: Project, secretId: string, count: number, size: number) {
  await h.db.insert(schema.secretAttachments).values(
    Array.from({ length: count }, () => ({
      id: crypto.randomUUID(),
      secretId,
      projectId: project.id,
      wrappedKey: 'v1.AAAA',
      keyVersion: project.keyVersion,
      meta: 'v1.AAAA',
      ciphertext: 'v1.AAAA',
      size,
    })),
  );
}

describe('attachments', () => {
  let alice: TestUser;
  let bob: TestUser;
  let project: Project;
  let secretId: string;

  beforeEach(async () => {
    alice = await h.signUp('alice@example.com');
    bob = await h.signUpInvited(alice, 'bob@example.com');
    const org = await alice.api.orgs.create({ name: 'Acme' });
    project = await alice.vault.createProject(org.id, 'backend');
    secretId = (
      await alice.vault.createSecret(project, {
        label: 'tls',
        type: 'note',
        payload: { fields: { content: 'certs attached' } },
      })
    ).id;
  });

  it('round-trips a file and stores only ciphertext', async () => {
    const file = bytes(70_000);
    const added = await alice.vault.addAttachment(project, secretId, {
      name: FILE_NAME,
      type: 'application/x-pem-file',
      bytes: file,
    });
    expect(added).toMatchObject({ name: FILE_NAME, size: file.length });

    const read = await alice.vault.readAttachment(project, secretId, added.id);
    expect(read.name).toBe(FILE_NAME);
    expect(read.type).toBe('application/x-pem-file');
    expect(read.bytes).toEqual(file);

    expect(await alice.vault.listAttachments(project, secretId)).toMatchObject([
      { id: added.id, name: FILE_NAME, size: file.length, createdByEmail: alice.email },
    ]);
    const { attachments } = await alice.api.attachments.list(project.id, secretId);
    expect(attachments[0]).not.toHaveProperty('ciphertext');

    const { secrets } = await alice.api.secrets.list(project.id);
    expect(secrets.find((s) => s.id === secretId)?.attachmentCount).toBe(1);

    const [row] = await h.db.select().from(schema.secretAttachments);
    expect(JSON.stringify(row)).not.toContain(FILE_NAME);

    const actions = (await h.db.select().from(schema.auditLog)).map((e) => e.action);
    expect(actions).toEqual(expect.arrayContaining(['attachment.add', 'attachment.read']));
    const read2 = (await h.db.select().from(schema.auditLog)).find(
      (e) => e.action === 'attachment.read',
    );
    expect(read2?.target).toBe('tls');
  });

  it('lets viewers download but not upload or delete, and hides it from non-members', async () => {
    const added = await alice.vault.addAttachment(project, secretId, {
      name: FILE_NAME,
      type: '',
      bytes: bytes(10),
    });
    await alice.api.members.share(project.id, { email: bob.email, role: 'viewer' });
    await alice.vault.maintain();
    const bobProject = await bob.api.projects.get(project.id);

    expect((await bob.vault.readAttachment(bobProject, secretId, added.id)).bytes).toEqual(
      bytes(10),
    );
    expect(
      await failure(
        bob.vault.addAttachment(bobProject, secretId, { name: 'x', type: '', bytes: bytes(1) }),
      ),
    ).toMatchObject({ status: 403 });
    expect(await failure(bob.api.attachments.remove(project.id, secretId, added.id))).toMatchObject(
      { status: 403 },
    );

    const carol = await h.signUpInvited(alice, 'carol@example.com');
    expect(await failure(carol.api.attachments.list(project.id, secretId))).toMatchObject({
      status: 404,
    });
    expect(await failure(carol.api.attachments.get(project.id, secretId, added.id))).toMatchObject({
      status: 404,
    });

    await alice.vault.removeAttachment(project, secretId, added.id);
    expect(await alice.vault.listAttachments(project, secretId)).toEqual([]);
    const actions = (await h.db.select().from(schema.auditLog)).map((e) => e.action);
    expect(actions).toContain('attachment.delete');
  });

  it('enforces size, count and project quota, and checks ciphertext against size', async () => {
    await expect(
      alice.vault.addAttachment(project, secretId, {
        name: 'big',
        type: '',
        bytes: new Uint8Array(MAX_ATTACHMENT_BYTES + 1),
      }),
    ).rejects.toThrow(/at most/);

    // A full-size file gets through the raised body limit.
    await alice.vault.addAttachment(project, secretId, {
      name: 'max',
      type: '',
      bytes: new Uint8Array(MAX_ATTACHMENT_BYTES),
    });

    // The stated size must match the ciphertext.
    const id = crypto.randomUUID();
    const dataKey = newAttachmentKey();
    const at = { projectId: project.id, secretId, attachmentId: id };
    const body = {
      id,
      keyVersion: 1,
      wrappedKey: wrapAttachmentKey(
        alice.vault.projectKey(project),
        { projectId: project.id, attachmentId: id, keyVersion: 1 },
        dataKey,
      ),
      meta: encryptAttachmentMeta(dataKey, at, { name: 'a', type: '' }),
      ciphertext: encryptAttachment(dataKey, at, randomBytes(100)),
      size: 100,
    };
    expect(
      await failure(alice.api.attachments.add(project.id, secretId, { ...body, size: 10 })),
    ).toMatchObject({ status: 400 });
    expect(
      await failure(
        alice.api.attachments.add(project.id, secretId, {
          ...body,
          size: MAX_ATTACHMENT_BYTES + 1,
        }),
      ),
    ).toMatchObject({ status: 400, code: 'validation_error' });
    expect(
      await failure(alice.api.attachments.add(project.id, secretId, { ...body, keyVersion: 2 })),
    ).toMatchObject({ status: 409, code: 'stale_key_version' });

    await alice.api.attachments.add(project.id, secretId, body);
    expect(await failure(alice.api.attachments.add(project.id, secretId, body))).toMatchObject({
      status: 409,
    });

    // Per secret count.
    await fillRows(project, secretId, MAX_ATTACHMENTS_PER_SECRET - 2, 1);
    expect(
      await failure(
        alice.vault.addAttachment(project, secretId, { name: 'n', type: '', bytes: bytes(1) }),
      ),
    ).toMatchObject({ status: 409, code: 'attachment_limit' });

    // Per project bytes, counted across secrets.
    const other = await alice.vault.createSecret(project, {
      label: 'other',
      type: 'note',
      payload: { fields: { content: 'x' } },
    });
    await fillRows(project, other.id, 1, MAX_ATTACHMENT_BYTES_PER_PROJECT - MAX_ATTACHMENT_BYTES);
    expect(
      await failure(
        alice.vault.addAttachment(project, other.id, { name: 'q', type: '', bytes: bytes(10) }),
      ),
    ).toMatchObject({ status: 413, code: 'attachment_quota' });
  });

  it('keeps attachments readable across a key rotation and checks the submitted set', async () => {
    const added = await alice.vault.addAttachment(project, secretId, {
      name: FILE_NAME,
      type: 'text/plain',
      bytes: bytes(500),
    });
    await alice.api.members.share(project.id, { email: bob.email, role: 'editor' });
    await alice.vault.maintain();
    await alice.api.members.remove(project.id, bob.vault.account.id);

    // A rotation that leaves an attachment out is refused.
    const material = await alice.api.projects.rotationMaterial(project.id);
    expect(material.attachments).toEqual([
      { id: added.id, secretId, wrappedKey: expect.any(String) },
    ]);
    const missing = await failure(
      alice.api.projects.rotate(project.id, {
        keyVersion: 2,
        members: material.members.map((m) => ({
          userId: m.userId,
          wrappedProjectKey: project.wrappedProjectKey!,
        })),
        secrets: material.secrets,
        attachments: [],
      }),
    );
    expect(missing).toMatchObject({ status: 409, code: 'rotation_mismatch' });

    const { rotated } = await alice.vault.maintain();
    expect(rotated.map((p) => p.keyVersion)).toEqual([2]);
    const [row] = await h.db
      .select()
      .from(schema.secretAttachments)
      .where(eq(schema.secretAttachments.id, added.id));
    expect(row!.keyVersion).toBe(2);

    const fresh = Vault.fromAccountKey(alice.api, alice.vault.account, alice.keys.accountKey);
    const current = await alice.api.projects.get(project.id);
    const read = await fresh.readAttachment(current, secretId, added.id);
    expect(read.name).toBe(FILE_NAME);
    expect(read.bytes).toEqual(bytes(500));
    // The old project object is stale now.
    await expect(fresh.readAttachment(project, secretId, added.id)).rejects.toThrow(
      /project key changed/,
    );
  });

  it('deletes attachments with their secret', async () => {
    await alice.vault.addAttachment(project, secretId, {
      name: FILE_NAME,
      type: '',
      bytes: bytes(5),
    });
    await alice.api.secrets.remove(project.id, secretId);
    expect(await h.db.select().from(schema.secretAttachments)).toEqual([]);
  });
});
