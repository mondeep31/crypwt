import { generateKeyPair, seal, toBase64Url, unseal, utf8Decode } from '@crypwt/crypto';
import { ApiError, CLI_LOGIN_CONTEXT, Vault } from '@crypwt/shared';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createSession } from '../src/lib/sessions';
import { CLI_LOGIN_TTL_MS } from '../src/services/cli-login';
import { createHarness, type Harness, type TestUser } from './harness';

let h: Harness;
let alice: TestUser;
beforeEach(async () => {
  h = await createHarness();
  alice = await h.signUp('alice@example.com');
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

/** The dashboard: a web session for the same account. */
async function dashboard(user: TestUser) {
  const token = await createSession(h.db, user.vault.account.id, 'web', {
    ip: '127.0.0.1',
    userAgent: 'test',
  });
  return h.client(token);
}

async function startLogin() {
  const pair = generateKeyPair();
  const started = await h.client().auth.cliLoginStart({
    publicKey: toBase64Url(pair.publicKey),
    deviceName: 'laptop',
  });
  return { pair, started };
}

describe('browser-approved CLI login', () => {
  it('hands the CLI a working session and the account key, sealed to its key', async () => {
    const { pair, started } = await startLogin();
    expect(started.code).toMatch(/^[A-Z0-9]{4}-[A-Z0-9]{4}$/);
    expect(started.verifyUrl).toBe(`https://vault.test/cli-login?code=${started.code}`);

    const poll = { code: started.code, pollSecret: started.pollSecret };
    expect(await h.client().auth.cliLoginPoll(poll)).toEqual({ status: 'pending' });

    const web = await dashboard(alice);
    // Codes are typed by people: case and the dash do not matter.
    const info = await web.account.cliLogin(started.code.toLowerCase().replace('-', ''));
    expect(info.deviceName).toBe('laptop');
    const sealedAccountKey = seal(
      new Uint8Array(Buffer.from(info.publicKey, 'base64url')),
      alice.keys.accountKey,
      CLI_LOGIN_CONTEXT.accountKey,
    );
    await web.account.approveCliLogin(started.code, { sealedAccountKey });

    const result = await h.client().auth.cliLoginPoll(poll);
    if (result.status !== 'approved') throw new Error(`expected approval, got ${result.status}`);
    expect(result.account.email).toBe('alice@example.com');
    const token = utf8Decode(unseal(pair.privateKey, result.sealedToken, CLI_LOGIN_CONTEXT.token));
    const accountKey = unseal(
      pair.privateKey,
      result.sealedAccountKey,
      CLI_LOGIN_CONTEXT.accountKey,
    );
    expect(accountKey).toEqual(alice.keys.accountKey);

    const cli = h.client(token);
    const vault = Vault.fromAccountKey(cli, await cli.account.get(), accountKey);
    expect(vault.account.email).toBe('alice@example.com');
    // Answered once, then gone.
    expect((await failure(h.client().auth.cliLoginPoll(poll))).status).toBe(410);
  });

  it('tells the CLI when the person declines', async () => {
    const { started } = await startLogin();
    await (await dashboard(alice)).account.denyCliLogin(started.code);
    const poll = { code: started.code, pollSecret: started.pollSecret };
    expect(await h.client().auth.cliLoginPoll(poll)).toEqual({ status: 'denied' });
  });

  it('only lets a dashboard session approve', async () => {
    const { started } = await startLogin();
    // alice.api is a CLI session.
    expect((await failure(alice.api.account.cliLogin(started.code))).status).toBe(403);
  });

  it('refuses a wrong poll secret and expires', async () => {
    const { started } = await startLogin();
    const wrong = { code: started.code, pollSecret: 'x'.repeat(43) };
    expect((await failure(h.client().auth.cliLoginPoll(wrong))).status).toBe(410);

    h.advanceUnlockClock(CLI_LOGIN_TTL_MS + 1);
    const web = await dashboard(alice);
    expect((await failure(web.account.cliLogin(started.code))).status).toBe(404);
  });
});
