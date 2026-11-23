import { ApiError, type Project, type SecretMeta } from '@crypwt/shared';
import { createHmac } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { schema } from '../src/db';
import { backoffMs, MAX_ATTEMPTS, processOutbox } from '../src/lib/notify';
import { outbound, pinnedLookup } from '../src/lib/webhook-target';
import { createHarness, type Harness, type TestUser } from './harness';

const realNet = { ...outbound };

interface Call {
  url: string;
  init: RequestInit;
  body: string;
  pinnedAddress: string | null;
}
let calls: Call[];
let respond: () => Response;
let lookups: number;

let h: Harness;
beforeEach(async () => {
  calls = [];
  respond = () => new Response('ok', { status: 200 });
  lookups = 0;
  outbound.fetch = async (url, init, pinnedAddress) => {
    calls.push({ url, init, body: String(init.body), pinnedAddress });
    return respond();
  };
  // Public by default; individual tests point names at private addresses.
  outbound.lookup = async () => {
    lookups++;
    return [{ address: '93.184.216.34', family: 4 }];
  };
  h = await createHarness();
});
afterEach(async () => {
  Object.assign(outbound, realNet);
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

const deliver = (now?: Date) =>
  processOutbox({ db: h.db, config: h.config, mailer: h.mailer }, now);

const LOGIN = { username: 'deploy', password: 'S3cr3t-value-do-not-leak' };

async function setup() {
  const alice = await h.signUp('alice@example.com');
  const bob = await h.signUpInvited(alice, 'bob@example.com');
  const carol = await h.signUpInvited(alice, 'carol@example.com');
  const org = await alice.api.orgs.create({ name: 'Acme' });
  const project = await alice.vault.createProject(org.id, 'backend');
  const secret = await alice.vault.createSecret(project, {
    label: 'db-root',
    type: 'login',
    payload: { fields: LOGIN },
  });
  for (const user of [bob, carol]) {
    await alice.api.members.share(project.id, { email: user.email, role: 'viewer' });
  }
  return { alice, bob, carol, orgId: org.id, project, secret };
}

async function update(user: TestUser, project: Project, secret: SecretMeta) {
  return user.vault.updateSecret(project, secret, {
    payload: { fields: { ...LOGIN, password: 'next-' + secret.version } },
  });
}

describe('watching a project', () => {
  it('emails watchers about changes, never the actor, and never secret material', async () => {
    const { alice, bob, carol, project, secret } = await setup();
    await bob.api.projects.watch(project.id);
    await alice.api.projects.watch(project.id);
    expect((await bob.api.projects.get(project.id)).watching).toBe(true);
    expect((await carol.api.projects.get(project.id)).watching).toBe(false);
    expect((await bob.api.projects.list()).projects[0]!.watching).toBe(true);
    expect((await bob.api.account.watches()).watches).toEqual([
      { projectId: project.id, projectName: 'backend', orgId: project.orgId, orgName: 'Acme' },
    ]);

    await update(alice, project, secret);
    const queued = await h.db.select().from(schema.outbox);
    expect(queued.map((row) => row.kind)).toEqual(['email']);

    // Nothing stored or sent carries the ciphertext or the value.
    const versions = await h.db.select().from(schema.secretVersions);
    const serialized = JSON.stringify(queued);
    for (const version of versions) expect(serialized).not.toContain(version.ciphertext);
    expect(serialized).not.toContain(LOGIN.password);

    expect(await deliver()).toEqual({ delivered: 1, retrying: 0, dropped: 0 });
    expect(h.sentNotifications).toHaveLength(1);
    const [mail] = h.sentNotifications;
    expect(mail!.to).toBe('bob@example.com');
    expect(mail!.subject).toBe('[crypwt] backend: secret.update db-root');
    expect(mail!.text).toContain('alice@example.com did secret.update db-root');
    expect(mail!.text).toContain('Organization: Acme');
    for (const version of versions) expect(mail!.text).not.toContain(version.ciphertext);
    expect(await h.db.select().from(schema.outbox)).toEqual([]);
  });

  it('stays quiet about reads, for unwatched members and after unwatching', async () => {
    const { alice, bob, project, secret } = await setup();
    await bob.api.projects.watch(project.id);
    await alice.vault.readSecret(project, secret.id);
    await alice.vault.readAll(project);
    expect(await h.db.select().from(schema.outbox)).toEqual([]);

    await bob.api.projects.unwatch(project.id);
    expect((await bob.api.account.watches()).watches).toEqual([]);
    await update(alice, project, secret);
    await deliver();
    expect(h.sentNotifications).toEqual([]);
  });

  it('only lets members watch, and drops watchers who lost access', async () => {
    const { alice, bob, project, secret } = await setup();
    const dave = await h.signUpInvited(alice, 'dave@example.com');
    expect((await failure(dave.api.projects.watch(project.id))).status).toBe(404);

    await bob.api.projects.watch(project.id);
    await alice.api.members.remove(project.id, bob.vault.account.id);
    expect((await bob.api.account.watches()).watches).toEqual([]);
    await h.db.delete(schema.outbox);
    await alice.api.secrets.update(project.id, secret.id, { label: 'db-admin' });
    expect(await h.db.select().from(schema.outbox)).toEqual([]);
  });

  it('drops emails instead of retrying when the server has no SMTP', async () => {
    const { alice, bob, project, secret } = await setup();
    await bob.api.projects.watch(project.id);
    await update(alice, project, secret);
    const mailer = { ...h.mailer, sendNotification: async () => false };
    expect(await processOutbox({ db: h.db, config: h.config, mailer })).toEqual({
      delivered: 0,
      retrying: 0,
      dropped: 1,
    });
  });
});

describe('org webhooks', () => {
  it('delivers signed metadata for subscribed events only', async () => {
    const { alice, bob, orgId, project, secret } = await setup();
    const { webhook, secret: signingSecret } = await alice.api.orgs.addWebhook(orgId, {
      url: 'https://hooks.example.com/crypwt',
      events: ['secret'],
    });
    expect(webhook).toMatchObject({ events: ['secret'], enabled: true, lastStatus: null });
    expect((await alice.api.orgs.webhooks(orgId)).webhooks.map((w) => w.id)).toEqual([webhook.id]);
    const [row] = await h.db.select().from(schema.orgWebhooks);
    expect(row!.secretEnc).not.toContain(signingSecret);

    // A member event does not match the subscription; reads never do.
    await alice.api.members.share(project.id, {
      email: (await h.signUpInvited(alice, 'erin@example.com')).email,
      role: 'viewer',
    });
    await alice.vault.readSecret(project, secret.id);
    await update(alice, project, secret);
    await bob.api.projects.get(project.id);

    expect(await deliver()).toMatchObject({ delivered: 1 });
    expect(calls).toHaveLength(1);
    const [call] = calls;
    expect(call!.url).toBe('https://hooks.example.com/crypwt');
    expect(call!.init.redirect).toBe('manual');
    const headers = call!.init.headers as Record<string, string>;
    expect(headers['content-type']).toBe('application/json');
    expect(headers['user-agent']).toBe('crypwt-webhook');
    expect(headers['x-crypwt-event']).toBe('secret.update');

    const body = JSON.parse(call!.body);
    expect(body).toMatchObject({
      event: 'secret.update',
      org: { id: orgId, name: 'Acme' },
      project: { id: project.id, name: 'backend' },
      target: 'db-root',
      actor: 'alice@example.com',
      via: 'cli',
    });
    expect(headers['x-crypwt-delivery']).toBe(body.id);
    const versions = await h.db.select().from(schema.secretVersions);
    for (const version of versions) expect(call!.body).not.toContain(version.ciphertext);

    // Verifies the way a receiver would.
    const match = /^t=(\d+),v1=([0-9a-f]{64})$/.exec(headers['x-crypwt-signature']!);
    expect(match).not.toBeNull();
    const expected = createHmac('sha256', signingSecret)
      .update(`${match![1]}.${call!.body}`)
      .digest('hex');
    expect(match![2]).toBe(expected);

    const [after] = (await alice.api.orgs.webhooks(orgId)).webhooks;
    expect(after).toMatchObject({ lastStatus: 200, lastError: null });
    expect(after!.lastDeliveryAt).not.toBeNull();
  });

  it('refuses private targets unless the server allows them', async () => {
    const { alice, orgId } = await setup();
    const add = (url: string) => alice.api.orgs.addWebhook(orgId, { url, events: ['secret'] });
    for (const url of [
      'http://10.0.0.1/hook',
      'http://example.com/hook',
      'https://127.0.0.1/hook',
      'https://10.0.0.1/hook',
      'https://169.254.169.254/latest',
      'https://[::1]/hook',
      'https://[::ffff:10.0.0.1]/hook',
    ]) {
      expect((await failure(add(url))).status, url).toBe(400);
    }
    outbound.lookup = async () => [
      { address: '93.184.216.34', family: 4 },
      { address: '192.168.1.5', family: 4 },
    ];
    expect(await failure(add('https://internal.example.com/hook'))).toMatchObject({
      status: 400,
      code: 'private_webhook_url',
    });
    expect((await alice.api.orgs.webhooks(orgId)).webhooks).toEqual([]);

    await h.close();
    h = await createHarness({ webhookAllowPrivate: true });
    const owner = await h.signUp('owner@example.com');
    const org = await owner.api.orgs.create({ name: 'Lab' });
    await owner.api.orgs.addWebhook(org.id, { url: 'https://10.0.0.1/hook', events: ['org'] });
    await owner.api.orgs.addWebhook(org.id, { url: 'http://localhost:8080/', events: ['org'] });
    expect(
      (
        await failure(
          owner.api.orgs.addWebhook(org.id, { url: 'http://10.0.0.1/', events: ['org'] }),
        )
      ).status,
    ).toBe(400);
  });

  it('re-checks the address at delivery time', async () => {
    const { alice, orgId, project, secret } = await setup();
    await alice.api.orgs.addWebhook(orgId, {
      url: 'https://hooks.example.com/',
      events: ['secret'],
    });
    outbound.lookup = async () => [{ address: '10.1.2.3', family: 4 }];
    await update(alice, project, secret);
    expect(await deliver()).toMatchObject({ retrying: 1 });
    expect(calls).toEqual([]);
    const [hook] = (await alice.api.orgs.webhooks(orgId)).webhooks;
    expect(hook!.lastError).toMatch(/private/);
  });

  it('connects to the address it checked, resolving the name only once', async () => {
    const { alice, orgId, project, secret } = await setup();
    await alice.api.orgs.addWebhook(orgId, {
      url: 'https://hooks.example.com/',
      events: ['secret'],
    });
    // A rebinding name: public when checked, private on any later answer.
    lookups = 0;
    outbound.lookup = async () => {
      lookups++;
      return [{ address: lookups === 1 ? '93.184.216.34' : '10.1.2.3', family: 4 }];
    };
    await update(alice, project, secret);
    expect(await deliver()).toMatchObject({ delivered: 1 });
    expect(lookups).toBe(1);
    expect(calls).toHaveLength(1);
    expect(calls[0]).toMatchObject({
      url: 'https://hooks.example.com/',
      pinnedAddress: '93.184.216.34',
    });
  });

  it('does not pin when private targets are allowed', async () => {
    await h.close();
    h = await createHarness({ webhookAllowPrivate: true });
    const owner = await h.signUp('owner@example.com');
    const org = await owner.api.orgs.create({ name: 'Internal' });
    const { webhook } = await owner.api.orgs.addWebhook(org.id, {
      url: 'http://localhost:8080/',
      events: ['org'],
    });
    await owner.api.orgs.testWebhook(org.id, webhook.id);
    expect(calls[0]!.pinnedAddress).toBeNull();
  });

  it('pins every lookup to one address, whatever name is asked for', () => {
    const answers: unknown[] = [];
    const v4 = pinnedLookup('93.184.216.34');
    v4('evil.example.com', {}, (err, address, family) => answers.push([err, address, family]));
    v4('evil.example.com', { all: true }, (err, list) => answers.push([err, list]));
    pinnedLookup('2606:4700::1')('x.example.com', {}, (_e, address, family) =>
      answers.push([address, family]),
    );
    expect(answers).toEqual([
      [null, '93.184.216.34', 4],
      [null, [{ address: '93.184.216.34', family: 4 }]],
      ['2606:4700::1', 6],
    ]);
  });

  it('retries failures with backoff and gives up after six attempts', async () => {
    const { alice, orgId, project, secret } = await setup();
    await alice.api.orgs.addWebhook(orgId, {
      url: 'https://hooks.example.com/',
      events: ['secret'],
    });
    respond = () => new Response('nope', { status: 500 });
    await update(alice, project, secret);

    let now = new Date();
    for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
      const run = await deliver(now);
      expect(calls).toHaveLength(attempt);
      if (attempt < MAX_ATTEMPTS) {
        expect(run).toEqual({ delivered: 0, retrying: 1, dropped: 0 });
        const [row] = await h.db.select().from(schema.outbox);
        expect(row!.attempts).toBe(attempt);
        expect(row!.nextAttemptAt.getTime() - now.getTime()).toBe(backoffMs(attempt));
        // Not due yet: nothing happens.
        expect(await deliver(new Date(now.getTime() + 1000))).toEqual({
          delivered: 0,
          retrying: 0,
          dropped: 0,
        });
        now = row!.nextAttemptAt;
      } else {
        expect(run).toEqual({ delivered: 0, retrying: 0, dropped: 1 });
      }
    }
    expect(backoffMs(1)).toBe(30_000);
    expect(backoffMs(2)).toBe(120_000);
    expect(await h.db.select().from(schema.outbox)).toEqual([]);
    const [hook] = (await alice.api.orgs.webhooks(orgId)).webhooks;
    expect(hook).toMatchObject({ lastStatus: 500, lastError: 'HTTP 500' });
  });

  it('treats a redirect as a failure', async () => {
    const { alice, orgId } = await setup();
    const { webhook } = await alice.api.orgs.addWebhook(orgId, {
      url: 'https://hooks.example.com/',
      events: ['org'],
    });
    respond = () => new Response(null, { status: 302, headers: { location: 'http://10.0.0.1/' } });
    const tested = await alice.api.orgs.testWebhook(orgId, webhook.id);
    expect(tested).toMatchObject({
      lastStatus: 302,
      lastError: 'redirect (HTTP 302) not followed',
    });
  });

  it('lets only org owners manage webhooks, and the test endpoint delivers at once', async () => {
    const { alice, bob, orgId } = await setup();
    const { webhook } = await alice.api.orgs.addWebhook(orgId, {
      url: 'https://hooks.example.com/',
      events: ['org', 'member'],
    });
    const outsider = await h.signUpInvited(alice, 'mallory@example.com');
    for (const [user, status] of [
      [bob, 403],
      [outsider, 404],
    ] as const) {
      expect((await failure(user.api.orgs.webhooks(orgId))).status).toBe(status);
      expect(
        (
          await failure(
            user.api.orgs.addWebhook(orgId, { url: 'https://x.example.com/', events: ['org'] }),
          )
        ).status,
      ).toBe(status);
      expect((await failure(user.api.orgs.removeWebhook(orgId, webhook.id))).status).toBe(status);
      expect((await failure(user.api.orgs.testWebhook(orgId, webhook.id))).status).toBe(status);
      expect(
        (await failure(user.api.orgs.updateWebhook(orgId, webhook.id, { enabled: false }))).status,
      ).toBe(status);
      expect((await failure(user.api.orgs.rotateWebhookSecret(orgId, webhook.id))).status).toBe(
        status,
      );
    }

    const tested = await alice.api.orgs.testWebhook(orgId, webhook.id);
    expect(tested).toMatchObject({ id: webhook.id, lastStatus: 200, lastError: null });
    expect(calls).toHaveLength(1);
    expect(JSON.parse(calls[0]!.body)).toMatchObject({
      event: 'webhook.test',
      project: null,
      actor: 'alice@example.com',
    });

    await alice.api.orgs.removeWebhook(orgId, webhook.id);
    expect((await alice.api.orgs.webhooks(orgId)).webhooks).toEqual([]);
    const { entries } = await alice.api.orgs.audit(orgId);
    expect(entries.map((e) => e.action)).toEqual(
      expect.arrayContaining(['org.webhook_add', 'org.webhook_remove']),
    );
    expect(entries.find((e) => e.action === 'org.webhook_add')!.target).toBe('hooks.example.com');
  });

  it('switches a webhook off and on, dropping what was queued while off', async () => {
    const { alice, orgId, project, secret } = await setup();
    const { webhook } = await alice.api.orgs.addWebhook(orgId, {
      url: 'https://hooks.example.com/',
      events: ['secret'],
    });
    await update(alice, project, secret);
    const off = await alice.api.orgs.updateWebhook(orgId, webhook.id, { enabled: false });
    expect(off).toMatchObject({ id: webhook.id, enabled: false });
    expect(await deliver()).toMatchObject({ delivered: 0, dropped: 1 });
    expect(calls).toEqual([]);

    const on = await alice.api.orgs.updateWebhook(orgId, webhook.id, { enabled: true });
    expect(on.enabled).toBe(true);
    await update(alice, project, { ...secret, version: secret.version + 1 });
    expect(await deliver()).toMatchObject({ delivered: 1 });
    expect(calls).toHaveLength(1);

    const { entries } = await alice.api.orgs.audit(orgId);
    const actions = entries.map((e) => e.action);
    expect(actions).toEqual(expect.arrayContaining(['org.webhook_disable', 'org.webhook_enable']));
    expect(entries.find((e) => e.action === 'org.webhook_disable')!.target).toBe(
      'hooks.example.com',
    );
  });

  it('checks the address again before switching a webhook back on', async () => {
    const { alice, orgId } = await setup();
    const { webhook } = await alice.api.orgs.addWebhook(orgId, {
      url: 'https://hooks.example.com/',
      events: ['org'],
    });
    await alice.api.orgs.updateWebhook(orgId, webhook.id, { enabled: false });
    outbound.lookup = async () => [{ address: '10.1.2.3', family: 4 }];
    expect(
      (await failure(alice.api.orgs.updateWebhook(orgId, webhook.id, { enabled: true }))).code,
    ).toBe('private_webhook_url');
    const [hook] = (await alice.api.orgs.webhooks(orgId)).webhooks;
    expect(hook!.enabled).toBe(false);
  });

  it('rotates the signing secret: the old one stops verifying at once', async () => {
    const { alice, orgId } = await setup();
    const { webhook, secret: oldSecret } = await alice.api.orgs.addWebhook(orgId, {
      url: 'https://hooks.example.com/',
      events: ['org'],
    });
    const rotated = await alice.api.orgs.rotateWebhookSecret(orgId, webhook.id);
    expect(rotated.webhook.id).toBe(webhook.id);
    expect(rotated.secret).not.toBe(oldSecret);
    expect(rotated.secret).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const [row] = await h.db.select().from(schema.orgWebhooks);
    expect(row!.secretEnc).not.toContain(rotated.secret);

    await alice.api.orgs.testWebhook(orgId, webhook.id);
    const call = calls.at(-1)!;
    const header = (call.init.headers as Record<string, string>)['x-crypwt-signature']!;
    const [, t, v1] = /^t=(\d+),v1=([0-9a-f]{64})$/.exec(header)!;
    const sign = (key: string) =>
      createHmac('sha256', key).update(`${t}.${call.body}`).digest('hex');
    expect(v1).toBe(sign(rotated.secret));
    expect(v1).not.toBe(sign(oldSecret));

    const { entries } = await alice.api.orgs.audit(orgId);
    expect(entries.find((e) => e.action === 'org.webhook_rotate')!.target).toBe(
      'hooks.example.com',
    );
  });

  it('refuses changes to a webhook through another org', async () => {
    const { alice, orgId } = await setup();
    const { webhook } = await alice.api.orgs.addWebhook(orgId, {
      url: 'https://hooks.example.com/',
      events: ['org'],
    });
    const other = await alice.api.orgs.create({ name: 'Other' });
    for (const attempt of [
      alice.api.orgs.updateWebhook(other.id, webhook.id, { enabled: false }),
      alice.api.orgs.rotateWebhookSecret(other.id, webhook.id),
    ]) {
      expect((await failure(attempt)).status).toBe(404);
    }
    const [hook] = (await alice.api.orgs.webhooks(orgId)).webhooks;
    expect(hook!.enabled).toBe(true);
  });

  it('caps an org at ten webhooks', async () => {
    const { alice, orgId } = await setup();
    for (let i = 0; i < 10; i++) {
      await alice.api.orgs.addWebhook(orgId, {
        url: `https://h${i}.example.com/`,
        events: ['org'],
      });
    }
    expect(
      (
        await failure(
          alice.api.orgs.addWebhook(orgId, { url: 'https://h10.example.com/', events: ['org'] }),
        )
      ).status,
    ).toBe(409);
  });

  it('notifies webhooks when a one-time link is opened', async () => {
    const { alice, orgId, project, secret } = await setup();
    await alice.api.orgs.addWebhook(orgId, {
      url: 'https://hooks.example.com/',
      events: ['share'],
    });
    const { link } = await alice.vault.shareSecret(project, secret.id, 1);
    const id = new URL(link).pathname.split('/').pop()!;
    await h.client().shares.open(id);
    await deliver();
    const events = calls.map((c) => JSON.parse(c.body));
    expect(events.map((e) => e.event).sort()).toEqual(['share.create', 'share.open']);
    expect(events.find((e) => e.event === 'share.open')).toMatchObject({
      actor: null,
      via: 'link',
      target: 'db-root',
    });
  });
});
