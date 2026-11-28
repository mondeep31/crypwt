import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { openBundle, parseShareLink, type Project } from '@crypwt/shared';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { buildLocalMcp } from '../../cli/src/commands/mcp';
import { createHarness, type Harness, type TestUser } from './harness';

// The local MCP server lives in the CLI; it is tested here against a real API.
let h: Harness;
let alice: TestUser;
let project: Project;
let passcodes: string[];
let mcp: Client;

const VALUES = ['postgres://secret-db', 'sk_live_topsecret', 'hunter2-login'];

beforeEach(async () => {
  h = await createHarness();
  alice = await h.signUp('alice@example.com');
  const org = await alice.api.orgs.create({ name: 'Acme' });
  project = await alice.vault.createProject(org.id, 'backend');
  await alice.vault.createSecret(project, {
    label: 'env',
    type: 'env',
    payload: { fields: { DB_URL: VALUES[0]!, STRIPE_KEY: VALUES[1]! } },
  });
  await alice.vault.createSecret(project, {
    label: 'db-root',
    type: 'login',
    payload: { fields: { username: 'root', password: VALUES[2]! } },
  });
  passcodes = [];
  const server = buildLocalMcp({
    openApi: async () => ({ api: alice.api }),
    openVault: async () => alice.vault,
    askHumanSecret: async () => passcodes.shift() ?? '',
  });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await server.connect(a);
  mcp = new Client({ name: 'test', version: '1' });
  await mcp.connect(b);
});
afterEach(async () => {
  await mcp.close();
  await h.close();
});

const call = async (name: string, args: Record<string, unknown>) => {
  const result = await mcp.callTool({ name, arguments: args });
  const text = (result.content as { text: string }[])[0]!.text;
  for (const value of VALUES) expect(text).not.toContain(value);
  return { error: Boolean(result.isError), text, json: () => JSON.parse(text) };
};

describe('local MCP server', () => {
  it('lists key names without values', async () => {
    const { json } = await call('list_keys', { project: 'backend' });
    expect(json().keys).toEqual([
      { name: 'DB_URL', kind: 'env', in: 'env' },
      { name: 'STRIPE_KEY', kind: 'env', in: 'env' },
      { name: 'db-root', kind: 'login' },
    ]);
  });

  it('offers no tool that writes or reads a value', async () => {
    const { tools } = await mcp.listTools();
    expect(tools.map((t) => t.name).sort()).toEqual([
      'create_share_link',
      'list_keys',
      'list_orgs',
      'list_projects',
    ]);
  });

  it('creates a link with a passcode the agent never sees', async () => {
    passcodes = ['desk-only-code', 'desk-only-code'];
    const { json, text } = await call('create_share_link', {
      project: 'backend',
      keys: ['STRIPE_KEY', 'db-root'],
    });
    expect(text).not.toContain('desk-only-code');
    const { id, key } = parseShareLink(json().url);
    const bundle = await openBundle(h.client(), id, key, 'desk-only-code');
    expect(bundle.items[0]!.payload.fields).toEqual({ STRIPE_KEY: VALUES[1] });
    expect(bundle.items[1]!.payload.fields.password).toBe(VALUES[2]);
  });

  it('refuses when the person cancels or the passcodes differ, and unknown keys', async () => {
    passcodes = ['abcdefg', 'abcdefX'];
    expect(await call('create_share_link', { project: 'backend', keys: ['DB_URL'] })).toMatchObject(
      {
        error: true,
        text: expect.stringContaining('did not match'),
      },
    );
    const missing = await call('create_share_link', { project: 'backend', keys: ['NOPE'] });
    expect(missing).toMatchObject({ error: true, text: expect.stringContaining('NOPE') });
    expect((await alice.api.shares.mine()).shares).toEqual([]);
  });
});
