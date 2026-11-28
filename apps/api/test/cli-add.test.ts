import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setIo, terminalIo, type Io } from '../../cli/src/prompt';
import type * as Session from '../../cli/src/session';
import { createHarness, type Harness, type TestUser } from './harness';

let h: Harness;
let alice: TestUser;
vi.mock('../../cli/src/session', async (load) => ({
  ...(await load<typeof Session>()),
  openApi: async () => ({ api: alice.api, url: '' }),
  openVault: async () => alice.vault,
}));
const { createProgram } = await import('../../cli/src/program');

let answers: string[];
let said: string[];
beforeEach(async () => {
  h = await createHarness();
  alice = await h.signUp('alice@example.com');
  said = [];
  const io: Io = {
    ...terminalIo,
    interactive: () => true,
    info: (t) => void said.push(t),
    out: (t) => void said.push(t),
    ask: async (q) => {
      said.push(q);
      return answers.shift() ?? '';
    },
    askHidden: async (q) => {
      said.push(q);
      return answers.shift() ?? '';
    },
    pick: async () => [0],
  };
  setIo(io);
});
afterEach(async () => {
  setIo(terminalIo);
  await h.close();
});

async function run(...args: string[]) {
  const program = createProgram().exitOverride();
  await program.parseAsync(['node', 'crypwt', ...args]);
}

describe('crypwt add', () => {
  it('adds several variables in one go, then sums up', async () => {
    const org = await alice.api.orgs.create({ name: 'Acme' });
    const project = await alice.vault.createProject(org.id, 'web');
    answers = [
      'DB_URL',
      'postgres://x',
      '',
      'API_KEY=sk_1',
      'y',
      'DB_URL',
      'postgres://y',
      'y',
      'n',
    ];
    await run('-p', 'web', 'add');
    const [env] = await alice.vault.readAll(project);
    expect(env).toMatchObject({ label: 'env', type: 'env' });
    expect(env!.payload.fields).toEqual({ DB_URL: 'postgres://y', API_KEY: 'sk_1' });
    const text = said.join('\n');
    expect(text).toContain('Add another variable?');
    expect(text).toContain('Saved 3 variables to web/env');
    expect(text).toContain('DB_URL  (replaced)');
    expect(text).not.toContain('postgres://');
  });
});
