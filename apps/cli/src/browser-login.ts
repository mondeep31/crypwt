import { generateKeyPair, toBase64Url, unseal, utf8Decode, wipe } from '@crypwt/crypto';
import { CLI_LOGIN_CONTEXT, Vault, type ApiClient } from '@crypwt/shared';
import { spawn } from 'node:child_process';
import { hostname } from 'node:os';
import { CliError, info, progress } from './prompt';

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/** Opens a URL in the default browser; the link is printed anyway in case this fails. */
function openBrowser(url: string): void {
  const command =
    process.platform === 'darwin' ? 'open' : process.platform === 'win32' ? 'explorer' : 'xdg-open';
  try {
    const child = spawn(command, [url], { stdio: 'ignore', detached: true });
    child.on('error', () => undefined);
    child.unref();
  } catch {
    // Headless machine: the person opens the printed link elsewhere.
  }
}

/**
 * `crypwt login` approved in the dashboard. A one-time key pair is made here; only its public
 * half leaves. The dashboard seals the account key to it, so the master password is never typed
 * in the terminal and the server never sees the key.
 */
export async function browserLogin(
  anonymous: ApiClient,
  authenticated: (token: string) => ApiClient,
  opts: { openBrowser?: boolean } = {},
): Promise<{ token: string; vault: Vault }> {
  const pair = generateKeyPair();
  try {
    const started = await anonymous.auth.cliLoginStart({
      publicKey: toBase64Url(pair.publicKey),
      deviceName: hostname().slice(0, 64) || 'terminal',
    });
    info(`\nOpen this page and approve the login:\n\n  ${started.verifyUrl}\n`);
    info(`Check that the page shows the code: ${started.code}\n`);
    if (opts.openBrowser !== false) openBrowser(started.verifyUrl);

    const deadline = Date.parse(started.expiresAt);
    const poll = { code: started.code, pollSecret: started.pollSecret };
    for (;;) {
      if (Date.now() > deadline)
        throw new CliError('the login request expired, run crypwt login again');
      progress('Waiting for approval in the browser...');
      const result = await anonymous.auth.cliLoginPoll(poll);
      if (result.status === 'denied') {
        progress(null);
        throw new CliError('the login was declined in the browser');
      }
      if (result.status === 'approved') {
        progress(null);
        const token = utf8Decode(
          unseal(pair.privateKey, result.sealedToken, CLI_LOGIN_CONTEXT.token),
        );
        const accountKey = unseal(
          pair.privateKey,
          result.sealedAccountKey,
          CLI_LOGIN_CONTEXT.accountKey,
        );
        // Opening the private key proves this is really the account's key.
        const vault = Vault.fromAccountKey(authenticated(token), result.account, accountKey);
        return { token, vault };
      }
      await sleep(started.intervalMs);
    }
  } finally {
    wipe(pair.privateKey);
  }
}
