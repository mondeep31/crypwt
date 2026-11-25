import { ApiError } from '@crypwt/shared';
import { PGlite } from '@electric-sql/pglite';
import { readFileSync } from 'node:fs';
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

/** Orgs other than the personal vault every account has. */
async function sharedOrgs(user: TestUser) {
  return (await user.api.orgs.list()).orgs.filter((o) => !o.personal);
}

describe('organizations', () => {
  let alice: TestUser;
  let bob: TestUser;
  let carol: TestUser;
  let orgId: string;

  beforeEach(async () => {
    alice = await h.signUp('alice@example.com');
    bob = await h.signUpInvited(alice, 'bob@example.com');
    carol = await h.signUpInvited(alice, 'carol@example.com');
    orgId = (await alice.api.orgs.create({ name: 'Acme' })).id;
  });

  it('makes the creator owner and hides the org from everyone else', async () => {
    expect(await sharedOrgs(alice)).toMatchObject([
      { id: orgId, name: 'Acme', role: 'owner', projectCount: 0, memberCount: 1 },
    ]);
    expect(await sharedOrgs(bob)).toEqual([]);
    for (const attempt of [
      bob.api.orgs.get(orgId),
      bob.api.orgs.members(orgId),
      bob.vault.createProject(orgId, 'sneaky'),
    ]) {
      expect((await failure(attempt)).status).toBe(404);
    }
  });

  it('lets any member create projects but only owners manage the org', async () => {
    await alice.api.orgs.addMember(orgId, { email: bob.email, role: 'member' });
    const project = await bob.vault.createProject(orgId, 'bobs');
    expect(project).toMatchObject({ orgId, role: 'owner', access: 'member', orgRole: 'member' });

    for (const attempt of [
      bob.api.orgs.update(orgId, { name: 'Mine' }),
      bob.api.orgs.addMember(orgId, { email: carol.email, role: 'member' }),
      bob.api.orgs.members(orgId),
      bob.api.orgs.remove(orgId),
    ]) {
      expect((await failure(attempt)).status).toBe(403);
    }
  });

  it('lets an org owner manage a project they cannot read', async () => {
    await alice.api.orgs.addMember(orgId, { email: bob.email, role: 'owner' });
    const project = await alice.vault.createProject(orgId, 'payments');
    const secret = await alice.vault.createSecret(project, {
      label: 'stripe',
      type: 'api_key',
      payload: { fields: { key: 'sk_live_x' } },
    });

    const seen = await bob.api.projects.get(project.id);
    expect(seen).toMatchObject({ access: 'org_owner', role: null, wrappedProjectKey: null });

    // Management works: rename, members, audit, sharing.
    await bob.api.projects.update(project.id, { name: 'payments-v2' });
    expect((await bob.api.members.list(project.id)).members).toHaveLength(1);
    await bob.api.orgs.audit(orgId, { projectId: project.id });
    await bob.api.members.share(project.id, { email: carol.email, role: 'viewer' });

    // Contents do not.
    for (const attempt of [
      bob.api.secrets.list(project.id),
      bob.api.secrets.get(project.id, secret.id),
      bob.api.projects.rotationMaterial(project.id),
    ]) {
      expect(await failure(attempt)).toMatchObject({ status: 403, code: 'no_project_key' });
    }

    // Sharing added Carol to the org; Alice's client hands over the key.
    const carolOrgs = await sharedOrgs(carol);
    expect(carolOrgs).toMatchObject([{ id: orgId, role: 'member' }]);
    await alice.vault.maintain();
    const carolProject = await carol.api.projects.get(project.id);
    expect((await carol.vault.readSecret(carolProject, secret.id)).payload.fields.key).toBe(
      'sk_live_x',
    );

    // Org owners can delete projects in their org.
    await bob.api.projects.remove(project.id);
    expect((await failure(alice.api.projects.get(project.id))).status).toBe(404);
  });

  it('removing someone from the org removes their projects and flags rotation', async () => {
    await alice.api.orgs.addMember(orgId, { email: bob.email, role: 'member' });
    const project = await alice.vault.createProject(orgId, 'shared');
    await alice.api.members.share(project.id, { email: bob.email, role: 'editor' });
    await alice.vault.fulfilKeyRequests();

    await alice.api.orgs.removeMember(orgId, id(bob));
    expect((await failure(bob.api.projects.get(project.id))).status).toBe(404);
    expect((await alice.api.projects.get(project.id)).needsRotation).toBe(true);
    const { rotated } = await alice.vault.maintain();
    expect(rotated.map((p) => p.id)).toEqual([project.id]);
  });

  it('keeps at least one owner on the org and on every project', async () => {
    expect(await failure(alice.api.orgs.removeMember(orgId, id(alice)))).toMatchObject({
      code: 'owner_required',
    });
    expect(await failure(alice.api.orgs.setMemberRole(orgId, id(alice), 'member'))).toMatchObject({
      code: 'owner_required',
    });

    await alice.api.orgs.addMember(orgId, { email: bob.email, role: 'owner' });
    await alice.api.orgs.addMember(orgId, { email: carol.email, role: 'member' });
    const carols = await carol.vault.createProject(orgId, 'carols');
    // Carol is the only owner of her project, so she cannot be dropped from the org yet.
    expect(await failure(bob.api.orgs.removeMember(orgId, id(carol)))).toMatchObject({
      code: 'owner_required',
    });
    await bob.api.members.share(carols.id, { email: alice.email, role: 'owner' });
    // Alice is an owner now but has no key yet: without Carol nobody could ever hand it over.
    expect(await failure(bob.api.orgs.removeMember(orgId, id(carol)))).toMatchObject({
      code: 'owner_required',
    });
    await carol.vault.fulfilKeyRequests();
    await bob.api.orgs.removeMember(orgId, id(carol));

    // With two org owners, either may leave.
    await bob.api.orgs.removeMember(orgId, id(bob));
    expect(await sharedOrgs(bob)).toEqual([]);
  });

  it('reports how many owners an org has', async () => {
    expect((await alice.api.orgs.get(orgId)).ownerCount).toBe(1);
    await alice.api.orgs.addMember(orgId, { email: bob.email, role: 'owner' });
    await alice.api.orgs.addMember(orgId, { email: carol.email, role: 'member' });
    expect(await alice.api.orgs.get(orgId)).toMatchObject({ ownerCount: 2, memberCount: 3 });
  });

  it('refuses to delete an org that still has projects', async () => {
    const project = await alice.vault.createProject(orgId, 'p');
    expect(await failure(alice.api.orgs.remove(orgId))).toMatchObject({ code: 'org_not_empty' });
    await alice.api.projects.remove(project.id);
    await alice.api.orgs.remove(orgId);
    expect(await sharedOrgs(alice)).toEqual([]);
  });

  it('turns an org invite into membership at registration', async () => {
    const result = await alice.api.orgs.addMember(orgId, {
      email: 'dave@example.com',
      role: 'owner',
    });
    expect(result).toMatchObject({ outcome: 'invited' });
    expect((await alice.api.orgs.members(orgId)).invites).toMatchObject([
      { email: 'dave@example.com', role: 'owner' },
    ]);
    const dave = await h.signUp(
      'dave@example.com',
      new URL(result.inviteUrl!).searchParams.get('invite')!,
    );
    expect(await sharedOrgs(dave)).toMatchObject([{ id: orgId, role: 'owner' }]);
  });

  it('records org and project events in the org audit log', async () => {
    const kept = await alice.vault.createProject(orgId, 'kept');
    expect((await alice.api.orgs.audit(orgId)).entries[0]).toMatchObject({
      action: 'project.create',
      projectName: 'kept',
    });
    await alice.api.projects.remove(kept.id);
    const project = await alice.vault.createProject(orgId, 'p');
    await alice.api.orgs.addMember(orgId, { email: bob.email, role: 'member' });
    await alice.api.projects.remove(project.id);
    const entries = (await alice.api.orgs.audit(orgId)).entries;
    // A project's history outlives it, still named, alongside its deletion.
    expect(entries.map((e) => e.action)).toEqual([
      'project.delete',
      'org.member_add',
      'project.create',
      'project.delete',
      'project.create',
      'org.create',
    ]);
    expect(entries.filter((e) => e.action === 'project.create').map((e) => e.projectName)).toEqual([
      'p',
      'kept',
    ]);
  });

  it('filters the audit log by project, deleted project and person, a page at a time', async () => {
    await alice.api.orgs.addMember(orgId, { email: bob.email, role: 'member' });
    const kept = await alice.vault.createProject(orgId, 'kept');
    const gone = await bob.vault.createProject(orgId, 'gone');
    await bob.api.projects.update(gone.id, { description: 'soon deleted' });
    await alice.api.projects.remove(gone.id);

    const filters = await alice.api.orgs.auditFilters(orgId);
    expect(filters.projects).toEqual([
      { id: kept.id, name: 'kept', deleted: false },
      { id: null, name: 'gone', deleted: true },
    ]);
    expect(filters.actors.map((a) => a.email)).toEqual([alice.email, bob.email]);

    const byProject = await alice.api.orgs.audit(orgId, { projectId: kept.id });
    expect(byProject.entries.map((e) => e.action)).toEqual(['project.create']);
    expect(byProject.entries[0]).toMatchObject({ projectId: kept.id, actorId: id(alice) });

    const byDeleted = await alice.api.orgs.audit(orgId, { projectName: 'gone' });
    expect(byDeleted.entries.map((e) => e.action)).toEqual(['project.update', 'project.create']);
    expect(byDeleted.entries.every((e) => e.projectId === null && e.projectName === 'gone')).toBe(
      true,
    );

    const byBob = await alice.api.orgs.audit(orgId, { actorId: id(bob) });
    expect(byBob.entries.map((e) => e.action)).toEqual(['project.update', 'project.create']);

    // Paging walks the whole log once, newest first, with no gaps or repeats.
    const all = (await alice.api.orgs.audit(orgId)).entries.map((e) => e.id);
    const walked: string[] = [];
    let before: string | undefined;
    do {
      const page = await alice.api.orgs.audit(orgId, { limit: 2, before });
      walked.push(...page.entries.map((e) => e.id));
      before = page.nextCursor ?? undefined;
    } while (before);
    expect(walked).toEqual(all);
    expect(all.length).toBeGreaterThan(2);

    // A member sees only their own entries, whatever they ask for.
    const bobs = await bob.api.orgs.audit(orgId);
    expect(bobs.entries.map((e) => e.action)).toEqual(['project.update', 'project.create']);
    expect(bobs.entries.every((e) => e.actorId === id(bob))).toBe(true);
    expect((await bob.api.orgs.audit(orgId, { actorId: id(alice) })).entries).toEqual([]);
    expect((await bob.api.orgs.audit(orgId, { projectId: kept.id })).entries).toEqual([]);
    expect(await bob.api.orgs.auditFilters(orgId)).toEqual({
      projects: [{ id: null, name: 'gone', deleted: true }],
      actors: [{ id: id(bob), email: bob.email }],
    });
    expect(
      (await failure(alice.api.orgs.audit(orgId, { projectId: kept.id, projectName: 'x' }))).status,
    ).toBe(400);
  });

  it('filters projects by org', async () => {
    const other = (await alice.api.orgs.create({ name: 'Other' })).id;
    await alice.vault.createProject(orgId, 'a');
    await alice.vault.createProject(other, 'b');
    expect((await alice.api.projects.list(other)).projects.map((p) => p.name)).toEqual(['b']);
    expect((await alice.api.projects.list()).projects).toHaveLength(2);
  });

  it('validates SSH keys before encrypting them', async () => {
    const project = await alice.vault.createProject(orgId, 'p');
    await expect(
      alice.vault.createSecret(project, {
        label: 'deploy',
        type: 'ssh_key',
        payload: { fields: { private_key: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA x' } },
      }),
    ).rejects.toThrow(/Private key: this is a public key/);
  });
});

describe('0001 migration', () => {
  it('moves existing projects into personal orgs and folds admin into owner', async () => {
    const pg = new PGlite();
    const run = async (file: string) => {
      const sql = readFileSync(new URL(`../drizzle/${file}`, import.meta.url), 'utf8');
      for (const statement of sql.split('--> statement-breakpoint')) {
        if (statement.trim()) await pg.exec(statement);
      }
    };
    await run('0000_init.sql');

    const user = (n: number) => `00000000-0000-4000-8000-00000000000${n}`;
    const project = (n: number) => `10000000-0000-4000-8000-00000000000${n}`;
    for (const n of [1, 2, 3]) {
      await pg.query(
        `insert into users (id, email, auth_hash, kdf_salt, kdf_params, wrapped_account_key,
           recovery_auth_hash, recovery_wrapped_account_key, public_key, wrapped_private_key, is_admin)
         values ($1, $2, 'h', 's', '{}', 'w', 'h', 'w', 'p', 'w', $3)`,
        [user(n), `user${n}@example.com`, n === 1],
      );
    }
    for (const n of [1, 2, 3]) {
      await pg.query(`insert into projects (id, name) values ($1, $2)`, [project(n), `p${n}`]);
    }
    const member = (p: number, u: number, role: string) =>
      pg.query(
        `insert into project_members (project_id, user_id, role, status, granted_via)
         values ($1, $2, $3, 'active', 'web')`,
        [project(p), user(u), role],
      );
    await member(1, 1, 'owner');
    await member(1, 2, 'admin');
    await member(2, 2, 'owner');
    await member(2, 3, 'viewer');
    // Project 3's owner was deleted long ago; only an editor remains.
    await member(3, 3, 'editor');

    await run('0001_orgs.sql');

    const roles = await pg.query<{ role: string }>(
      `select role from project_members where project_id = $1 and user_id = $2`,
      [project(1), user(2)],
    );
    expect(roles.rows[0]!.role).toBe('owner');

    const placement = await pg.query<{ project: string; org: string; creator: string | null }>(
      `select p.name as project, o.name as org, o.created_by as creator
       from projects p join organizations o on o.id = p.org_id order by p.name`,
    );
    expect(placement.rows).toEqual([
      { project: 'p1', org: 'user1', creator: user(1) },
      { project: 'p2', org: 'user2', creator: user(2) },
      { project: 'p3', org: 'Imported', creator: null },
    ]);

    const orgMembers = await pg.query<{ org: string; email: string; role: string }>(
      `select o.name as org, u.email, m.role from org_members m
       join organizations o on o.id = m.org_id join users u on u.id = m.user_id
       order by o.name, u.email`,
    );
    expect(orgMembers.rows).toEqual([
      { org: 'Imported', email: 'user1@example.com', role: 'owner' },
      { org: 'Imported', email: 'user3@example.com', role: 'member' },
      { org: 'user1', email: 'user1@example.com', role: 'owner' },
      { org: 'user1', email: 'user2@example.com', role: 'member' },
      { org: 'user2', email: 'user2@example.com', role: 'owner' },
      { org: 'user2', email: 'user3@example.com', role: 'member' },
    ]);
    await pg.close();
  });
});
