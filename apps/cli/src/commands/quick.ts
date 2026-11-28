import {
  checkSharePasscode,
  isEnvKey,
  openBundle,
  parseShareLink,
  type Project,
  type ApiClient,
  type SecretMeta,
  type Vault,
} from '@crypwt/shared';
import type { Command } from 'commander';
import { pickProject } from '../pick';
import {
  ask,
  askHidden,
  CliError,
  confirm,
  info,
  interactive,
  out,
  readStdin,
  select,
  selectMany,
} from '../prompt';
import { apiUrl, client, openApi, openVault } from '../session';
import { listShareables, SHARE_EXPIRES, toSelection } from '../shareable';
import { generatePassword } from './secrets';

const ENV_LABEL = 'env';

/** The env secret a key goes into: the only one, a chosen one, or a new `env`. */
async function pickEnvSecret(api: ApiClient, project: Project, label?: string) {
  const { secrets } = await api.secrets.list(project.id);
  if (label) {
    const found = secrets.find((s) => s.label === label);
    if (found && found.type !== 'env') {
      throw new CliError(`"${label}" is a ${found.type} secret, not an env set`);
    }
    return { label, existing: found };
  }
  const envs = secrets.filter((s) => s.type === 'env');
  if (envs.length === 0) return { label: ENV_LABEL, existing: undefined };
  const chosen = await select<SecretMeta>(
    'Env set',
    envs.map((s) => ({ label: s.label, hint: `v${s.version}`, value: s })),
    Math.max(
      0,
      envs.findIndex((s) => s.label === ENV_LABEL),
    ),
  );
  return { label: chosen.label, existing: chosen };
}

/**
 * The key, and the value too when `KEY=value` was typed or pasted in one go. Asks again on
 * a name that cannot be a variable.
 */
async function askKey(given?: string): Promise<{ key: string; value?: string }> {
  if (given) {
    if (!isEnvKey(given)) throw new CliError(`"${given}" is not a valid variable name`);
    return { key: given };
  }
  for (;;) {
    const typed = (await ask('Key name (or KEY=value): ')).trim();
    const eq = typed.indexOf('=');
    const key = (eq > 0 ? typed.slice(0, eq) : typed).replace(/^export\s+/, '').trim();
    if (isEnvKey(key)) {
      if (eq < 0) return { key };
      const value = typed
        .slice(eq + 1)
        .trim()
        .replace(/^(['"])(.*)\1$/, '$2');
      if (value) return { key, value };
      return { key };
    }
    info('Use letters, digits and _, not starting with a digit (e.g. DATABASE_URL).');
  }
}

/** A yes/no question where Enter means yes. */
async function confirmYes(question: string): Promise<boolean> {
  if (!interactive()) return false;
  return !/^n(o)?$/i.test((await ask(`${question} [Y/n] `)).trim());
}

/** The closing summary of `crypwt add`: what went where. */
export function summaryBox(
  project: string,
  label: string,
  version: number,
  saved: { key: string; replaced: boolean }[],
): string {
  if (saved.length === 0) return 'Nothing was saved.';
  const lines = [
    `✓ Saved ${saved.length} variable${saved.length === 1 ? '' : 's'} to ${project}/${label}`,
    '',
    ...saved.map((s) => `  ${s.key}${s.replaced ? '  (replaced)' : ''}`),
    '',
    `  version ${version}`,
  ];
  const width = Math.max(...lines.map((l) => [...l].length));
  const row = (text: string) => `│ ${text}${' '.repeat(width - [...text].length)} │`;
  return [`╭${'─'.repeat(width + 2)}╮`, ...lines.map(row), `╰${'─'.repeat(width + 2)}╯`].join('\n');
}

async function askValue(fromStdin: boolean): Promise<string> {
  if (fromStdin || !interactive()) return (await readStdin()).replace(/\r?\n$/, '');
  const value = await askHidden('Value (hidden): ');
  if (!value) throw new CliError('the value is empty');
  return value;
}

async function askPasscode(generate: boolean): Promise<string> {
  if (generate) {
    const code = generatePassword(16)
      .replace(/[^A-Za-z0-9]/g, '')
      .slice(0, 12);
    // Goes to stderr, for the person: it must not end up next to the link in a pipe.
    info(`Passcode: ${code}`);
    return code;
  }
  for (;;) {
    const first = await askHidden('Set a passcode for this link (min 6): ');
    try {
      checkSharePasscode(first);
    } catch (error) {
      info((error as Error).message);
      continue;
    }
    if ((await askHidden('Repeat it: ')) === first) return first;
    info('They did not match, try again.');
  }
}

export function registerQuickCommands(program: Command): void {
  const projectOf = () => program.opts<{ project?: string }>().project;

  program
    .command('add [key]')
    .description('add an environment variable: pick workspace and project, type the key and value')
    .option('--org <name>', 'workspace (asked when not given)')
    .option('-l, --label <label>', 'env set to add to (default: env)')
    .option('--stdin', 'read the value from standard input')
    .action(
      async (
        keyArg: string | undefined,
        opts: { org?: string; label?: string; stdin?: boolean },
      ) => {
        const { api } = await openApi();
        const project = await pickProject(api, { org: opts.org, project: projectOf() });
        const picked = await pickEnvSecret(api, project, opts.label);
        const { label } = picked;
        let { existing } = picked;
        let vault: Vault | undefined;
        const saved: { key: string; replaced: boolean }[] = [];
        let version = 0;
        let nextKey = keyArg;
        for (;;) {
          const typed = await askKey(nextKey);
          nextKey = undefined;
          const value = typed.value ?? (await askValue(Boolean(opts.stdin)));
          const key = typed.key;
          vault ??= await openVault(`add ${key} to ${project.name}`);
          // Saved one at a time, so stopping half way keeps what was already entered.
          const current = existing ? await vault.readSecret(project, existing.id) : undefined;
          const replaced = Boolean(current && key in current.payload.fields);
          if (replaced && !(await confirm(`${key} already exists in ${label}, overwrite?`))) {
            info(`  skipped ${key}`);
          } else if (!existing || !current) {
            existing = await vault.createSecret(project, {
              label,
              type: 'env',
              payload: { fields: { [key]: value } },
            });
            version = existing.version;
            saved.push({ key, replaced });
            info(`  ✓ ${key}`);
          } else {
            existing = await vault.updateSecret(project, existing, {
              payload: { ...current.payload, fields: { ...current.payload.fields, [key]: value } },
            });
            version = existing.version;
            saved.push({ key, replaced });
            info(`  ✓ ${key}${replaced ? ' (replaced)' : ''}`);
          }
          // Piped input or a key given on the command line adds just that one.
          if (opts.stdin || keyArg || !interactive()) break;
          if (!(await confirmYes('Add another variable?'))) break;
        }
        info(summaryBox(project.name, label, version, saved));
      },
    );

  const share = program
    .command('send')
    .description('pick env keys and secrets, set a passcode, and get a one-time link')
    .option('--org <name>', 'workspace (asked when not given)')
    .option('-e, --expires <time>', 'how long an unopened link lasts: 1h | 24h | 7d')
    .option('--generate-passcode', 'make up a passcode and show it instead of asking')
    .action(async (opts: { org?: string; expires?: string; generatePasscode?: boolean }) => {
      if (!interactive()) {
        throw new CliError('crypwt send needs a terminal; agents can use the crypwt mcp tools');
      }
      let hours = opts.expires ? SHARE_EXPIRES[opts.expires] : undefined;
      if (opts.expires && !hours) throw new CliError('--expires must be one of: 1h, 24h, 7d');
      const { api } = await openApi();
      const project = await pickProject(api, { org: opts.org, project: projectOf() });
      const vault = await openVault(`choose what to share from ${project.name}`);
      const items = await listShareables(vault, project);
      if (items.length === 0) throw new CliError(`${project.name} has nothing to share yet`);
      const picked = await selectMany(
        'Share which?',
        items.map((item) => ({
          label: item.name,
          hint: item.kind === 'env' ? `env · ${item.secret}` : item.kind,
          value: item,
        })),
      );
      hours ??= await select('Link expires if unopened in', [
        { label: '24 hours', value: 24 as const },
        { label: '1 hour', value: 1 as const },
        { label: '7 days', value: 168 as const },
      ]);
      const passcode = await askPasscode(Boolean(opts.generatePasscode));
      const {
        link,
        expiresAt,
        items: names,
      } = await vault.shareBundle(project, toSelection(picked), passcode, hours);
      out(link);
      info(
        [
          `Shares ${names.join(', ')} from ${project.name}.`,
          `Opens once, with the passcode; the page clears 5 minutes after it is opened.`,
          `Unopened, it expires ${new Date(expiresAt).toLocaleString()}.`,
          'Send the passcode through a different channel than the link.',
        ].join('\n'),
      );
    });

  share
    .command('open <link>')
    .description('open a passcode-protected link in the terminal')
    .action(async (link: string) => {
      const { id, key } = parseShareLink(link);
      const api = client(apiUrl());
      const passcode = await askHidden('Passcode: ');
      const bundle = await openBundle(api, id, key, passcode);
      info(`From ${bundle.project}. This link is now used up.`);
      for (const item of bundle.items) {
        if (item.type === 'env') {
          for (const [k, v] of Object.entries(item.payload.fields)) out(`${k}=${v}`);
        } else {
          out(`# ${item.label} (${item.type})`);
          for (const [k, v] of Object.entries(item.payload.fields)) out(`${k}: ${v}`);
        }
      }
    });
}
