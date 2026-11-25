import { parseTotp, totp } from '@crypwt/crypto';
import { ApiError } from '@crypwt/shared';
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

async function enableTotp(user: TestUser) {
  const { secret } = await user.api.account.totpSetup();
  await user.api.account.totpEnable(totp(parseTotp(secret)));
}

describe('org security policies', () => {
  let alice: TestUser;
  let bob: TestUser;
  let orgId: string;

  beforeEach(async () => {
    alice = await h.signUp('alice@example.com');
    bob = await h.signUpInvited(alice, 'bob@example.com');
    orgId = (await alice.api.orgs.create({ name: 'Acme' })).id;
  });

  it('starts from the defaults and merges each change into the stored policy', async () => {
    expect((await alice.api.orgs.get(orgId)).policy).toEqual({
      require2fa: false,
      allowedEmailDomains: [],
      shareLinks: true,
      agentShares: 'allow',
      breachCheck: false,
    });
    await alice.api.orgs.update(orgId, { policy: { shareLinks: false } });
    const org = await alice.api.orgs.update(orgId, {
      name: 'Acme Inc',
      policy: { allowedEmailDomains: ['Example.com'], breachCheck: true },
    });
    expect(org).toMatchObject({
      name: 'Acme Inc',
      policy: { shareLinks: false, allowedEmailDomains: ['example.com'], breachCheck: true },
    });
    const [stored] = await h.db
      .select({ policy: schema.organizations.policy })
      .from(schema.organizations)
      .where(eq(schema.organizations.id, orgId));
    expect(stored!.policy).toEqual({
      shareLinks: false,
      allowedEmailDomains: ['example.com'],
      breachCheck: true,
    });
    const log = await alice.api.orgs.audit(orgId);
    expect(log.entries.filter((e) => e.action === 'org.policy').map((e) => e.target)).toEqual([
      'domains=example.com, breachCheck=on',
      'shareLinks=off',
    ]);
  });

  it('lets only owners change the policy', async () => {
    await alice.api.orgs.addMember(orgId, { email: bob.email, role: 'member' });
    const refused = await failure(bob.api.orgs.update(orgId, { policy: { require2fa: true } }));
    expect(refused).toMatchObject({ status: 403, code: 'insufficient_role' });
    expect((await alice.api.orgs.get(orgId)).policy.require2fa).toBe(false);
  });

  it('blocks members without two-factor login until they turn it on', async () => {
    await alice.api.orgs.addMember(orgId, { email: bob.email, role: 'member' });
    const project = await alice.vault.createProject(orgId, 'backend');
    await alice.api.members.share(project.id, { email: bob.email, role: 'viewer' });
    await alice.vault.maintain();
    await enableTotp(alice);
    await alice.api.orgs.update(orgId, { policy: { require2fa: true } });

    for (const attempt of [
      bob.api.orgs.templates(orgId),
      bob.api.secrets.list(project.id),
      bob.vault.createProject(orgId, 'more'),
    ]) {
      expect(await failure(attempt)).toMatchObject({ status: 403, code: 'mfa_required' });
    }
    expect((await failure(bob.api.orgs.templates(orgId))).message).toContain('Acme');
    // Listing and reading the org still work, so clients can explain the block.
    expect((await bob.api.orgs.list()).orgs.find((o) => o.id === orgId)).toBeDefined();
    expect((await bob.api.orgs.get(orgId)).policy.require2fa).toBe(true);
    // Alice has a second factor and keeps working.
    expect((await alice.api.secrets.list(project.id)).secrets).toEqual([]);

    await enableTotp(bob);
    expect((await bob.api.secrets.list(project.id)).secrets).toEqual([]);
    expect(await bob.api.orgs.templates(orgId)).toHaveProperty('templates');
  });

  it('counts a passkey as a second factor', async () => {
    await alice.api.orgs.addMember(orgId, { email: bob.email, role: 'member' });
    await alice.api.orgs.update(orgId, { policy: { require2fa: true } });
    expect(await failure(bob.api.orgs.templates(orgId))).toMatchObject({ code: 'mfa_required' });
    await h.db.insert(schema.passkeys).values({
      userId: bob.vault.account.id,
      credentialId: 'cred-1',
      publicKey: 'pk',
      name: 'Laptop',
      wrappedAccountKey: 'wrapped',
    });
    expect(await bob.api.orgs.templates(orgId)).toHaveProperty('templates');
  });

  it('lets an owner without two-factor turn the requirement off again', async () => {
    await alice.api.orgs.update(orgId, { policy: { require2fa: true } });
    expect(await failure(alice.api.orgs.members(orgId))).toMatchObject({ code: 'mfa_required' });
    expect(await failure(alice.api.orgs.update(orgId, { name: 'Renamed' }))).toMatchObject({
      code: 'mfa_required',
    });
    const org = await alice.api.orgs.update(orgId, { policy: { require2fa: false } });
    expect(org.policy.require2fa).toBe(false);
    expect((await alice.api.orgs.members(orgId)).members).toHaveLength(1);
  });

  it('lets a blocked member leave', async () => {
    await alice.api.orgs.addMember(orgId, { email: bob.email, role: 'member' });
    await alice.api.orgs.update(orgId, { policy: { require2fa: true } });
    await bob.api.orgs.removeMember(orgId, bob.vault.account.id);
    expect((await bob.api.orgs.list()).orgs.find((o) => o.id === orgId)).toBeUndefined();
  });

  it('only lets addresses at allowed domains be added, shared with or invited', async () => {
    const project = await alice.vault.createProject(orgId, 'backend');
    await alice.api.orgs.update(orgId, { policy: { allowedEmailDomains: ['acme.com'] } });
    for (const attempt of [
      alice.api.orgs.addMember(orgId, { email: bob.email, role: 'member' }),
      alice.api.orgs.addMember(orgId, { email: 'new@elsewhere.org', role: 'member' }),
      alice.api.members.share(project.id, { email: bob.email, role: 'viewer' }),
      alice.api.members.share(project.id, { email: 'new@elsewhere.org', role: 'viewer' }),
    ]) {
      expect(await failure(attempt)).toMatchObject({ status: 403, code: 'domain_not_allowed' });
    }
    expect(
      await alice.api.orgs.addMember(orgId, { email: 'dev@acme.com', role: 'member' }),
    ).toMatchObject({ outcome: 'invited' });
    expect(
      await alice.api.members.share(project.id, { email: 'ops@ACME.com', role: 'viewer' }),
    ).toMatchObject({ outcome: 'invited' });
  });

  it('leaves existing members alone when domains are restricted', async () => {
    await alice.api.orgs.addMember(orgId, { email: bob.email, role: 'member' });
    await alice.api.orgs.update(orgId, { policy: { allowedEmailDomains: ['acme.com'] } });
    expect((await alice.api.orgs.members(orgId)).members).toHaveLength(2);
    expect(await bob.api.orgs.templates(orgId)).toHaveProperty('templates');
  });

  it('refuses one-time share links when they are turned off', async () => {
    const project = await alice.vault.createProject(orgId, 'backend');
    const secret = await alice.vault.createSecret(project, {
      label: 'token',
      type: 'api_key',
      payload: { fields: { key: 'k' } },
    });
    await alice.api.orgs.update(orgId, { policy: { shareLinks: false } });
    expect(await failure(alice.vault.shareSecret(project, secret.id, 1))).toMatchObject({
      status: 403,
      code: 'share_links_disabled',
    });
    await alice.api.orgs.update(orgId, { policy: { shareLinks: true } });
    expect((await alice.vault.shareSecret(project, secret.id, 1)).link).toContain('#');
  });

  it('refuses agent shares when they are off', async () => {
    await alice.vault.createProject(orgId, 'backend');
    const { token } = await alice.api.account.createToken({ name: 'agent' });
    await alice.api.orgs.update(orgId, { policy: { agentShares: 'off' } });
    const result = await h.callTool(token, 'share_project', {
      project: 'backend',
      email: bob.email,
    });
    expect(result.isError).toBe(true);
    expect(result.text).toContain('does not let agents share');
    const members = await h.db
      .select()
      .from(schema.projectMembers)
      .where(eq(schema.projectMembers.userId, bob.vault.account.id));
    expect(members).toEqual([]);
  });

  it('holds agent shares for confirmation when the org asks for it', async () => {
    const project = await alice.vault.createProject(orgId, 'backend');
    const { token } = await alice.api.account.createToken({ name: 'agent' });
    await alice.api.orgs.update(orgId, { policy: { agentShares: 'confirm' } });
    expect(alice.vault.account.confirmAgentShares).toBe(false);
    await h.callTool(token, 'share_project', { project: 'backend', email: bob.email });

    const { requests } = await alice.api.members.keyRequests();
    expect(requests).toEqual([
      expect.objectContaining({ email: bob.email, confirmRequired: true }),
    ]);

    const held = await alice.vault.maintain();
    expect(held.fulfilled).toEqual([]);
    expect(held.awaitingConfirmation.map((r) => r.email)).toEqual([bob.email]);

    const confirmed = await alice.vault.maintain(async () => true);
    expect(confirmed.fulfilled).toHaveLength(1);
    const [member] = await h.db
      .select({ status: schema.projectMembers.status })
      .from(schema.projectMembers)
      .where(
        and(
          eq(schema.projectMembers.projectId, project.id),
          eq(schema.projectMembers.userId, bob.vault.account.id),
        ),
      );
    expect(member!.status).toBe('active');
  });

  it('does not ask for confirmation of grants made by hand', async () => {
    const project = await alice.vault.createProject(orgId, 'backend');
    await alice.api.orgs.update(orgId, { policy: { agentShares: 'confirm' } });
    await alice.api.members.share(project.id, { email: bob.email, role: 'viewer' });
    const { requests } = await alice.api.members.keyRequests();
    expect(requests[0]!.confirmRequired).toBe(false);
    expect((await alice.vault.maintain()).fulfilled).toHaveLength(1);
  });
});
