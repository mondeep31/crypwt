import {
  createAccount,
  derivePasswordKeys,
  deriveRecoveryKeys,
  enrollPassword,
  enrollRecovery,
  fingerprint,
  fromBase64Url,
  unwrapAccountKey,
  unwrapAccountKeyWithRecovery,
  wipe,
} from '@crypwt/crypto';
import { ApiError, MIN_PASSWORD_LENGTH, Vault } from '@crypwt/shared';
import type { Command } from 'commander';
import { browserLogin } from '../browser-login';
import { ask, askHidden, CliError, confirm, info, masterPassword, out, table } from '../prompt';
import {
  apiUrl,
  clearSession,
  client,
  keyState,
  openApi,
  openVault,
  saveSession,
  setInsecureKeyStore,
  type KeyState,
} from '../session';
import { credentials, readConfig } from '../store';

async function newPassword(): Promise<string> {
  if (process.env.CRYPWT_NEW_PASSWORD) return checked(process.env.CRYPWT_NEW_PASSWORD);
  const first = checked(await askHidden('New master password: '));
  if ((await askHidden('Repeat it: ')) !== first) throw new CliError('passwords do not match');
  return first;
}

function checked(password: string): string {
  if (password.length < MIN_PASSWORD_LENGTH) {
    throw new CliError(`the master password needs at least ${MIN_PASSWORD_LENGTH} characters`);
  }
  return password;
}

const KEY_STATE: Record<KeyState, string> = {
  'touch-id': 'sealed, Touch ID opens it',
  insecure: 'stored in plain form (crypwt unlock --secure to stop)',
  shell: 'unlocked in this shell',
  locked: 'not stored, commands ask for the master password',
};

const UNLOCK_MESSAGE: Record<KeyState, string> = {
  'touch-id': 'Unlocked. Commands that read secrets ask for Touch ID.',
  insecure: 'Unlocked. The key is stored in plain form; nothing will ask again.',
  shell: 'Unlocked for this shell.',
  locked: 'No Touch ID here, so the key is not stored; commands ask for the master password.',
};

function showRecoveryKey(recoveryKey: string): void {
  info('\nRecovery key. It is shown once and is the only way back in if you forget the password:');
  out(recoveryKey);
  info('');
}

export function registerAccountCommands(program: Command): void {
  program
    .command('register')
    .description('create an account')
    .option('--url <url>', 'server URL, e.g. https://vault.example.com/api')
    .option('--email <email>')
    .option('--invite <token>', 'invite token, needed once the instance has its first account')
    .action(async (opts: { url?: string; email?: string; invite?: string }) => {
      const url = apiUrl(opts.url);
      const api = client(url);
      const { mode } = await api.auth.signupMode();
      if (mode === 'invite_only' && !opts.invite) {
        throw new CliError('this server only accepts invited addresses, pass --invite <token>');
      }
      const email = opts.email ?? (await ask('Email: '));
      const password = process.env.CRYPWT_PASSWORD
        ? checked(process.env.CRYPWT_PASSWORD)
        : await newPassword();

      info('Deriving keys...');
      const keys = await createAccount(password);
      const { account, token } = await api.auth.register({
        email,
        authKey: keys.authKey,
        kdfSalt: keys.kdfSalt,
        kdfParams: keys.kdfParams,
        wrappedAccountKey: keys.wrappedAccountKey,
        recoveryAuthKey: keys.recoveryAuthKey,
        recoveryWrappedAccountKey: keys.recoveryWrappedAccountKey,
        publicKey: keys.publicKey,
        wrappedPrivateKey: keys.wrappedPrivateKey,
        inviteToken: opts.invite,
        client: 'cli',
      });
      const vault = Vault.fromAccountKey(client(url, token), account, keys.accountKey);
      await saveSession(url, account.email, token!, vault);
      info(`Registered ${account.email}${account.isAdmin ? ' as instance admin' : ''}.`);
      showRecoveryKey(keys.recoveryKey);
    });

  program
    .command('login')
    .description('log in: approve in the browser, or use the master password with --password')
    .option('--url <url>', 'server URL, e.g. https://vault.example.com/api')
    .option('--email <email>', 'log in with this email and the master password')
    .option('--password', 'type the master password here instead of approving in the browser')
    .option('--no-browser', 'print the approval link without opening a browser')
    .option('--totp <code>', 'two-factor code')
    .action(
      async (opts: {
        url?: string;
        email?: string;
        password?: boolean;
        browser: boolean;
        totp?: string;
      }) => {
        const url = apiUrl(opts.url);
        const api = client(url);
        if (!opts.password && !opts.email && !process.env.CRYPWT_PASSWORD) {
          const { token, vault } = await browserLogin(api, (t) => client(url, t), {
            openBrowser: opts.browser,
          });
          await saveSession(url, vault.account.email, token, vault);
          info(`Logged in as ${vault.account.email}.`);
          return;
        }
        const email = opts.email ?? readConfig().email ?? (await ask('Email: '));
        const password = await masterPassword();

        const pre = await api.auth.prelogin(email);
        const { authKey, kek } = await derivePasswordKeys(password, pre.kdfSalt, pre.kdfParams);
        let totpCode = opts.totp ?? process.env.CRYPWT_TOTP;
        let session;
        for (;;) {
          try {
            session = await api.auth.login({ email, authKey, totpCode, client: 'cli' });
            break;
          } catch (error) {
            if (error instanceof ApiError && error.code === 'totp_required' && !totpCode) {
              totpCode = await ask('Two-factor code: ');
              continue;
            }
            throw error;
          }
        }
        const accountKey = unwrapAccountKey(kek, session.account.wrappedAccountKey);
        wipe(kek);
        const vault = Vault.fromAccountKey(client(url, session.token), session.account, accountKey);
        await saveSession(url, session.account.email, session.token!, vault);
        info(`Logged in as ${session.account.email}.`);
      },
    );

  program
    .command('logout')
    .description('end the session and forget the keys on this machine')
    .action(async () => {
      const url = apiUrl();
      const token = (await credentials(url)).get('token');
      if (token)
        await client(url, token)
          .auth.logout()
          .catch(() => undefined);
      await clearSession(url);
      info('Logged out.');
    });

  program
    .command('lock')
    .description('forget the decryption key but stay logged in')
    .action(async () => {
      await clearSession(apiUrl(), true);
      info('Locked. The next command that reads a secret asks for the master password.');
    });

  program
    .command('unlock')
    .description('enter the master password once; later commands ask for Touch ID instead')
    .option(
      '--remember-insecurely',
      'store the key in plain form so nothing asks again (any program running as you can read it)',
    )
    .option('--secure', 'stop storing the key in plain form')
    .action(async (opts: { rememberInsecurely?: boolean; secure?: boolean }) => {
      const url = apiUrl();
      if (opts.rememberInsecurely) {
        info('WARNING: with the key stored in plain form, any program running as you, AI agents');
        info('included, can read every secret you have access to without asking.');
        if (!(await confirm('Store the key in plain form?'))) throw new CliError('not changed');
      }
      // Start from the password, so the key is sealed afresh.
      await clearSession(url, true);
      const vault = await openVault();
      if (opts.rememberInsecurely || opts.secure) {
        await setInsecureKeyStore(url, opts.rememberInsecurely === true, vault);
      }
      info(UNLOCK_MESSAGE[keyState(await credentials(url))]);
    });

  program
    .command('sync')
    .description('hand keys to newly shared members and rotate keys after removals')
    .action(async () => {
      await openVault('hand keys to new members');
      info('Up to date.');
    });

  program
    .command('whoami')
    .description('show the current account')
    .action(async () => {
      const { api, url } = await openApi();
      const account = await api.account.get();
      const state = keyState(await credentials(url));
      out(
        table([
          ['email', account.email],
          ['server', url],
          ['fingerprint', fingerprint(fromBase64Url(account.publicKey))],
          ['two-factor', account.totpEnabled ? 'on' : 'off'],
          ['confirm agent shares', account.confirmAgentShares ? 'on' : 'off'],
          ['key', KEY_STATE[state]],
          ['project', readConfig().project?.name ?? '-'],
        ]),
      );
    });

  program
    .command('password')
    .description('change the master password')
    .action(async () => {
      const vault = await openVault('change your master password');
      const { account } = vault;
      const current = await derivePasswordKeys(
        await masterPassword('Current master password: '),
        account.kdfSalt,
        account.kdfParams,
      );
      const next = await enrollPassword(vault.exportAccountKey(), await newPassword());
      await vault.api.account.changePassword({ currentAuthKey: current.authKey, ...next });
      info('Password changed. Other sessions were signed out.');
    });

  program
    .command('delete-account')
    .description('permanently delete this account, and the projects only you belong to')
    .option('-y, --yes', 'do not ask')
    .action(async (opts: { yes?: boolean }) => {
      const { api, url } = await openApi();
      const account = await api.account.get();
      if (!opts.yes && !(await confirm(`Delete ${account.email}? This cannot be undone.`))) {
        throw new CliError('not deleted');
      }
      const { authKey } = await derivePasswordKeys(
        await masterPassword(),
        account.kdfSalt,
        account.kdfParams,
      );
      await api.account.delete(authKey);
      await clearSession(url);
      info(`Deleted ${account.email}.`);
    });

  program
    .command('recover')
    .description('set a new master password using the recovery key')
    .option('--url <url>')
    .option('--email <email>')
    .action(async (opts: { url?: string; email?: string }) => {
      const url = apiUrl(opts.url);
      const api = client(url);
      const email = opts.email ?? readConfig().email ?? (await ask('Email: '));
      const recoveryKey = process.env.CRYPWT_RECOVERY_KEY ?? (await askHidden('Recovery key: '));
      const { recoveryAuthKey, recoveryKek } = deriveRecoveryKeys(recoveryKey);
      const started = await api.auth.recoverStart(email, recoveryAuthKey);
      const accountKey = unwrapAccountKeyWithRecovery(
        recoveryKek,
        started.recoveryWrappedAccountKey,
      );

      const password = await enrollPassword(accountKey, await newPassword());
      const { recoveryKey: replacement, ...recovery } = enrollRecovery(accountKey);
      await api.auth.recoverComplete({
        recoveryToken: started.recoveryToken,
        ...password,
        ...recovery,
      });
      wipe(accountKey, recoveryKek);
      await clearSession(url);
      info('Password reset. Every session was signed out.');
      showRecoveryKey(replacement);
      info('Log in with: crypwt login');
    });

  const mfa = program.command('mfa').description('two-factor authentication for this account');
  mfa
    .command('enable')
    .description('require a code from an authenticator app at login')
    .action(async () => {
      const { api } = await openApi();
      const { secret, uri } = await api.account.totpSetup();
      info('Add this to an authenticator app:');
      out(`secret  ${secret}`);
      out(`uri     ${uri}`);
      const { recoveryCodes } = await api.account.totpEnable(await ask('Code from the app: '));
      info('\nTwo-factor is on. Recovery codes, each usable once:');
      out(recoveryCodes.join('\n'));
    });
  mfa
    .command('disable')
    .description('stop requiring a code at login')
    .action(async () => {
      const { api } = await openApi();
      const account = await api.account.get();
      const { authKey } = await derivePasswordKeys(
        await masterPassword(),
        account.kdfSalt,
        account.kdfParams,
      );
      await api.account.totpDisable(authKey, await ask('Two-factor or recovery code: '));
      info('Two-factor is off.');
    });

  const token = program.command('token').description('API tokens for the MCP endpoint');
  token
    .command('create <name>')
    .description('create a token an agent can use to list and share projects')
    .option('--days <n>', 'expire after this many days', (v) => Number.parseInt(v, 10))
    .action(async (name: string, opts: { days?: number }) => {
      const { api, url } = await openApi();
      const created = await api.account.createToken({ name, expiresInDays: opts.days });
      info('Token, shown once. It can list labels and manage sharing, never read values:');
      out(created.token);
      info(`\nMCP endpoint: ${url}/mcp`);
    });
  token
    .command('list')
    .description('list tokens')
    .action(async () => {
      const { api } = await openApi();
      const { tokens } = await api.account.tokens();
      out(
        table(
          tokens.map((t) => [
            t.name,
            t.id,
            t.lastUsedAt?.slice(0, 10) ?? 'never',
            t.expiresAt?.slice(0, 10) ?? 'never',
          ]),
          ['NAME', 'ID', 'LAST USED', 'EXPIRES'],
        ),
      );
    });
  token
    .command('revoke <name-or-id>')
    .description('revoke a token')
    .action(async (reference: string) => {
      const { api } = await openApi();
      const { tokens } = await api.account.tokens();
      const matches = tokens.filter((t) => t.id === reference || t.name === reference);
      if (matches.length !== 1)
        throw new CliError(matches.length ? 'several tokens match, use the id' : 'no such token');
      await api.account.revokeToken(matches[0]!.id);
      info(`Revoked ${matches[0]!.name}.`);
    });

  program
    .command('agent-shares <mode>')
    .description('whether shares made by agents need your confirmation: confirm | auto')
    .action(async (mode: string) => {
      if (mode !== 'confirm' && mode !== 'auto')
        throw new CliError('mode must be "confirm" or "auto"');
      const { api } = await openApi();
      await api.account.update({ confirmAgentShares: mode === 'confirm' });
      info(
        mode === 'confirm'
          ? 'Agent shares now wait for your confirmation.'
          : 'Agent shares are completed automatically.',
      );
    });

  program
    .command('invite <email>')
    .description('let an address register on this instance (instance admin)')
    .action(async (email: string) => {
      const { api } = await openApi();
      const result = await api.admin.invite(email);
      if (result.emailed) info(`Invite emailed to ${result.email}.`);
      else {
        info(`Send this link to ${result.email}:`);
        out(result.inviteUrl!);
      }
    });
}
