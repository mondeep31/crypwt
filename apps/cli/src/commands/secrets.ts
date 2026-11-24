import {
  inspectPrivateKey,
  parseTotp,
  SshKeyError,
  totp,
  totpSecondsRemaining,
} from '@crypwt/crypto';
import {
  formatDotenv,
  hasTag,
  sshKeySummary,
  isEnvKey,
  parseDotenv,
  MAX_ATTACHMENT_BYTES,
  SECRET_TYPES,
  secretType,
  TEMPLATE_PREFIX,
  type DecryptedSecret,
  type Project,
  type SecretMeta,
  type SecretPayload,
  type Vault,
} from '@crypwt/shared';
import type { Command } from 'commander';
import { spawn } from 'node:child_process';
import { randomInt } from 'node:crypto';
import { readFileSync, statSync, writeFileSync } from 'node:fs';
import { basename } from 'node:path';
import {
  ask,
  askHidden,
  CliError,
  confirm,
  info,
  interactive,
  out,
  readStdin,
  table,
  writeValue,
} from '../prompt';
import { findProject, findSecret, openApi, openVault } from '../session';

/** `--expires` values for share links, in hours. */
const SHARE_EXPIRY: Record<string, 1 | 24 | 168> = { '1h': 1, '1d': 24, '7d': 168 };

const collect = (value: string, previous: string[] = []) => [...previous, value];

function splitPair(pair: string, flag: string): [string, string] {
  const eq = pair.indexOf('=');
  if (eq < 1) throw new CliError(`${flag} expects key=value`);
  return [pair.slice(0, eq), pair.slice(eq + 1)];
}

const ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%^*-_=+';

/** Uniform over the alphabet: `randomInt` rejects biased draws. */
export function generatePassword(length = 32): string {
  if (!Number.isInteger(length) || length < 12 || length > 256) {
    throw new CliError('generated length must be between 12 and 256');
  }
  return Array.from({ length }, () => ALPHABET[randomInt(ALPHABET.length)]).join('');
}

export function writePrivate(path: string, content: string | Uint8Array, overwrite = true): void {
  writeFileSync(path, content, { mode: 0o600, flag: overwrite ? 'w' : 'wx' });
}

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MiB`;
}

async function findAttachment(vault: Vault, project: Project, secretId: string, name: string) {
  const files = await vault.listAttachments(project, secretId);
  const matches = files.filter((f) => f.name === name);
  if (matches.length === 0) throw new CliError(`no attachment named "${name}"`);
  if (matches.length > 1) {
    throw new CliError(`several attachments are named "${name}"; detach and re-attach to rename`);
  }
  return matches[0]!;
}

/** Writes a value for capture: no trailing newline is added when piped. */
function emit(value: string): void {
  writeValue(value);
}

async function upsert(
  vault: Vault,
  project: Project,
  label: string,
  type: string,
  build: (existing?: DecryptedSecret) => SecretPayload,
): Promise<'created' | 'updated'> {
  const { secrets } = await vault.api.secrets.list(project.id);
  const existing = secrets.find((s) => s.label === label);
  if (!existing) {
    await vault.createSecret(project, { label, type, payload: build() });
    return 'created';
  }
  if (existing.type !== type) {
    throw new CliError(`"${label}" already exists with type ${existing.type}`);
  }
  const current = await vault.readSecret(project, existing.id);
  // Tags and the rotation interval are kept unless the builder replaces them.
  await vault.updateSecret(project, existing, {
    payload: { ...current.payload, ...build(current) },
  });
  return 'updated';
}

interface SetOptions {
  type?: string;
  field?: string[];
  file?: string[];
  stdin?: string;
  generate?: string[];
  note?: string;
  tag?: string[];
}

interface ListOptions {
  tag?: string;
  tags?: boolean;
  starred?: boolean;
}

export function registerSecretCommands(program: Command): void {
  const projectOf = () => program.opts<{ project?: string }>().project;
  const secret = program.command('secret').description('secrets in the selected project');

  secret
    .command('types')
    .description('list the built-in secret types and their fields')
    .action(() => {
      out(
        table(
          SECRET_TYPES.map((t) => [
            t.id,
            t.name,
            t.freeform
              ? 'any key=value'
              : t.fields.map((f) => (f.required ? `${f.key}*` : f.key)).join(', '),
          ]),
          ['TYPE', 'NAME', 'FIELDS (* required)'],
        ),
      );
    });

  secret
    .command('list')
    .alias('ls')
    .description('list labels and types')
    .option('--tag <tag>', 'only secrets with this tag (decrypts to check)')
    .option('-T, --tags', "decrypt to show each secret's tags")
    .option('-s, --starred', 'only your starred secrets')
    .action(async (opts: ListOptions) => {
      let rows: (SecretMeta & { tags?: string[] })[];
      // Tags are inside the encrypted payload, so filtering or showing them needs the vault.
      if (opts.tag !== undefined || opts.tags) {
        const vault = await openVault('read tags');
        const project = await findProject(vault.api, projectOf());
        const all = await vault.readAll(project);
        rows = all
          .filter((s) => opts.tag === undefined || hasTag(s.payload, opts.tag))
          .map(({ payload, ...meta }) => ({ ...meta, tags: payload.tags }));
      } else {
        const { api } = await openApi();
        const project = await findProject(api, projectOf());
        rows = (await api.secrets.list(project.id)).secrets;
      }
      if (opts.starred) rows = rows.filter((s) => s.favorite);

      const showStar = rows.some((s) => s.favorite);
      const showTags = rows.some((s) => s.tags?.length);
      out(
        table(
          rows.map((s) => [
            ...(showStar ? [s.favorite ? '*' : ''] : []),
            s.label,
            s.type,
            `v${s.version}`,
            s.updatedAt.slice(0, 10),
            ...(showTags ? [(s.tags ?? []).join(', ')] : []),
          ]),
          [
            ...(showStar ? [' '] : []),
            'LABEL',
            'TYPE',
            'VERSION',
            'UPDATED',
            ...(showTags ? ['TAGS'] : []),
          ],
        ),
      );
    });

  for (const [name, starred] of [
    ['star', true],
    ['unstar', false],
  ] as const) {
    secret
      .command(`${name} <label>`)
      .description(starred ? 'mark a secret as a favourite (just for you)' : 'remove the star')
      .action(async (label: string) => {
        const { api } = await openApi();
        const project = await findProject(api, projectOf());
        const meta = await findSecret(api, project, label);
        if (starred) await api.secrets.favorite(project.id, meta.id);
        else await api.secrets.unfavorite(project.id, meta.id);
        info(`${starred ? 'Starred' : 'Unstarred'} "${label}".`);
      });
  }

  secret
    .command('set <label>')
    .description('create a secret, or add a new version of an existing one')
    .option(
      '-t, --type <type>',
      'secret type, see: crypwt secret types (or tpl:<id>, see: crypwt org templates)',
    )
    .option(
      '-f, --field <key=value>',
      'set a field (visible in shell history, prefer the prompt)',
      collect,
    )
    .option('--file <key=path>', 'read a field from a file', collect)
    .option('--stdin <key>', 'read a field from standard input')
    .option('-g, --generate <key[:length]>', 'fill a field with a random password', collect)
    .option('--note <text>', 'free text stored encrypted with the secret')
    .option('--tag <tag>', 'tag the secret (repeatable; replaces existing tags)', collect)
    .action(async (label: string, opts: SetOptions) => {
      const vault = await openVault(`save "${label}"`);
      const project = await findProject(vault.api, projectOf());
      const { secrets } = await vault.api.secrets.list(project.id);
      const existing = secrets.find((s) => s.label === label);
      const type = opts.type ?? existing?.type ?? 'login';
      if (existing && existing.type !== type) {
        throw new CliError(`"${label}" already exists with type ${existing.type}`);
      }
      // Org templates are fetched only for template types; built-in types need no request.
      const templates = type.startsWith(TEMPLATE_PREFIX)
        ? (await vault.api.orgs.templates(project.orgId)).templates
        : undefined;
      const definition = secretType(type, templates);
      if (!existing && type.startsWith(TEMPLATE_PREFIX) && definition.freeform) {
        throw new CliError(`no template "${type}" in this org, see: crypwt org templates`);
      }

      const fields: Record<string, string> = {};
      for (const pair of opts.field ?? []) {
        const [key, value] = splitPair(pair, '--field');
        fields[key] = value;
      }
      for (const pair of opts.file ?? []) {
        const [key, path] = splitPair(pair, '--file');
        fields[key] = readFileSync(path, 'utf8');
      }
      if (opts.stdin) fields[opts.stdin] = (await readStdin()).replace(/\r?\n$/, '');
      for (const spec of opts.generate ?? []) {
        const [key, length] = spec.split(':');
        fields[key!] = generatePassword(length ? Number(length) : undefined);
      }

      const previous = existing ? await vault.readSecret(project, existing.id) : undefined;
      const supplied = Object.keys(fields).length > 0;
      if (!supplied && interactive()) {
        // Nothing on the command line: walk through the fields of the type.
        for (const field of definition.fields) {
          const current = previous?.payload.fields[field.key];
          const suffix =
            current !== undefined ? ' (enter keeps current)' : field.required ? '' : ' (optional)';
          const question = `${field.label}${suffix}: `;
          const answer = field.sensitive ? await askHidden(question) : await ask(question);
          if (answer) fields[field.key] = answer;
        }
      }
      if (
        Object.keys(fields).length === 0 &&
        !previous &&
        opts.note === undefined &&
        opts.tag === undefined
      ) {
        throw new CliError(
          definition.freeform ? 'pass at least one --field key=value' : 'no field values given',
        );
      }

      const payload: SecretPayload = {
        ...previous?.payload,
        fields: { ...previous?.payload.fields, ...fields },
        notes: opts.note ?? previous?.payload.notes,
        tags: opts.tag ?? previous?.payload.tags,
      };
      if (existing) await vault.updateSecret(project, existing, { payload }, { templates });
      else await vault.createSecret(project, { label, type, payload }, { templates });
      info(`${existing ? 'Updated' : 'Created'} "${label}" in "${project.name}".`);
    });

  secret
    .command('get <label>')
    .description('decrypt a secret')
    .option('-f, --field <key>', 'print only this field')
    .option('--version <n>', 'an earlier version', (v) => Number.parseInt(v, 10))
    .option('--json', 'print all fields as JSON')
    .action(async (label: string, opts: { field?: string; version?: number; json?: boolean }) => {
      const vault = await openVault(`show "${label}"`);
      const project = await findProject(vault.api, projectOf());
      const meta = await findSecret(vault.api, project, label);
      const { payload } = await vault.readSecret(project, meta.id, opts.version);

      if (opts.json) return emit(JSON.stringify(payload, null, 2));
      const keys = Object.keys(payload.fields);
      if (opts.field) {
        const value = payload.fields[opts.field];
        if (value === undefined)
          throw new CliError(`"${label}" has no field "${opts.field}" (has: ${keys.join(', ')})`);
        return emit(value);
      }
      if (keys.length === 1) return emit(payload.fields[keys[0]!]!);
      out(
        table(
          keys.map((key) => [
            key,
            payload.fields[key]!.includes('\n')
              ? '(multiple lines, use --field)'
              : payload.fields[key]!,
          ]),
        ),
      );
      if (payload.notes) out(`\n${payload.notes}`);
    });

  secret
    .command('rename <label> <new-label>')
    .description('change a label')
    .action(async (label: string, next: string) => {
      const { api } = await openApi();
      const project = await findProject(api, projectOf());
      const meta = await findSecret(api, project, label);
      await api.secrets.update(project.id, meta.id, { label: next });
      info(`Renamed "${label}" to "${next}".`);
    });

  secret
    .command('rm <label>')
    .description('delete a secret and its history')
    .option('-y, --yes', 'do not ask')
    .action(async (label: string, opts: { yes?: boolean }) => {
      const { api } = await openApi();
      const project = await findProject(api, projectOf());
      const meta = await findSecret(api, project, label);
      if (!opts.yes && !(await confirm(`Delete "${label}" from "${project.name}"?`)))
        throw new CliError('not deleted');
      await api.secrets.remove(project.id, meta.id);
      info(`Deleted "${label}".`);
    });

  secret
    .command('history <label>')
    .description('versions of a secret')
    .action(async (label: string) => {
      const { api } = await openApi();
      const project = await findProject(api, projectOf());
      const meta = await findSecret(api, project, label);
      const { versions } = await api.secrets.versions(project.id, meta.id);
      out(
        table(
          versions.map((v) => [
            `v${v.version}`,
            v.createdAt.replace('T', ' ').slice(0, 19),
            v.createdByEmail ?? '-',
          ]),
          ['VERSION', 'CREATED (UTC)', 'BY'],
        ),
      );
    });

  secret
    .command('info <label>')
    .description(
      'what is known about a secret without decrypting it; never asks, never shows values',
    )
    .option('--json', 'print as JSON')
    .action(async (label: string, opts: { json?: boolean }) => {
      const { api } = await openApi();
      const project = await findProject(api, projectOf());
      const meta = await findSecret(api, project, label);
      const { versions } = await api.secrets.versions(project.id, meta.id);
      const latest = versions.find((v) => v.version === meta.version) ?? versions[0];
      const details = {
        label: meta.label,
        type: meta.type,
        project: project.name,
        version: meta.version,
        versions: versions.length,
        created: meta.createdAt,
        updated: meta.updatedAt,
        updatedBy: latest?.createdByEmail ?? null,
        starred: meta.favorite === true,
        attachments: meta.attachmentCount ?? 0,
      };
      if (opts.json) return out(JSON.stringify(details, null, 2));
      const when = (iso: string) => `${iso.replace('T', ' ').slice(0, 19)} UTC`;
      out(
        table([
          ['label', details.label],
          ['type', details.type],
          ['project', details.project],
          ['version', `v${details.version} (${details.versions} kept)`],
          ['created', when(details.created)],
          [
            'updated',
            `${when(details.updated)}${details.updatedBy ? ` by ${details.updatedBy}` : ''}`,
          ],
          ['starred', details.starred ? 'yes' : 'no'],
          ['attachments', String(details.attachments)],
        ]),
      );
    });

  secret
    .command('share <label>')
    .description('print a one-time link that reveals the secret once, to anyone who has it')
    .option('-e, --expires <time>', '1h | 1d | 7d', '1d')
    .action(async (label: string, opts: { expires: string }) => {
      const hours = SHARE_EXPIRY[opts.expires];
      if (!hours)
        throw new CliError(`--expires must be one of: ${Object.keys(SHARE_EXPIRY).join(', ')}`);
      const vault = await openVault(`make a share link for "${label}"`);
      const project = await findProject(vault.api, projectOf());
      const meta = await findSecret(vault.api, project, label);
      const { link, expiresAt } = await vault.shareSecret(project, meta.id, hours);
      // The link alone goes to stdout, so it can be piped; advice goes to stderr.
      out(link);
      info(
        `Works once, until ${new Date(expiresAt).toLocaleString()}. Send it privately. ` +
          'The key is after the #; the server never sees it.',
      );
    });

  // --- attachments --------------------------------------------------------------

  secret
    .command('attach <label> <file>')
    .description('encrypt a file (up to 5 MiB) and attach it to a secret')
    .option('-n, --name <name>', 'name to store it under (default: the file name)')
    .action(async (label: string, file: string, opts: { name?: string }) => {
      let size: number;
      try {
        size = statSync(file).size;
      } catch {
        throw new CliError(`cannot read ${file}`);
      }
      if (size > MAX_ATTACHMENT_BYTES) {
        throw new CliError(`files can be at most ${MAX_ATTACHMENT_BYTES / 1024 / 1024} MiB`);
      }
      const vault = await openVault(`attach a file to "${label}"`);
      const project = await findProject(vault.api, projectOf());
      const meta = await findSecret(vault.api, project, label);
      const name = opts.name ?? basename(file);
      const added = await vault.addAttachment(project, meta.id, {
        name,
        type: '',
        bytes: new Uint8Array(readFileSync(file)),
      });
      info(`Attached "${added.name}" (${formatSize(added.size)}) to "${label}".`);
    });

  secret
    .command('files <label>')
    .description('list the files attached to a secret')
    .action(async (label: string) => {
      const vault = await openVault(`list the files of "${label}"`);
      const project = await findProject(vault.api, projectOf());
      const meta = await findSecret(vault.api, project, label);
      const files = await vault.listAttachments(project, meta.id);
      if (files.length === 0) {
        info(`No files attached to "${label}".`);
        return;
      }
      out(
        table(
          files.map((f) => [f.name, formatSize(f.size), f.createdAt.slice(0, 10)]),
          ['NAME', 'SIZE', 'ADDED'],
        ),
      );
    });

  secret
    .command('file <label> <name>')
    .description('decrypt an attached file and save it')
    .option('-o, --output <path>', 'where to write it (default: ./<name>)')
    .option('-f, --force', 'overwrite an existing file')
    .action(async (label: string, name: string, opts: { output?: string; force?: boolean }) => {
      const vault = await openVault(`save a file from "${label}"`);
      const project = await findProject(vault.api, projectOf());
      const meta = await findSecret(vault.api, project, label);
      const attachment = await findAttachment(vault, project, meta.id, name);
      const file = await vault.readAttachment(project, meta.id, attachment.id);
      // A stored name is never trusted as a path: only its last component is used.
      const path = opts.output ?? (basename(file.name) || 'attachment');
      try {
        writePrivate(path, file.bytes, opts.force === true);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === 'EEXIST') {
          throw new CliError(`${path} already exists; pass --force to overwrite`);
        }
        throw error;
      }
      info(`Wrote ${path} (${formatSize(file.bytes.length)}).`);
    });

  secret
    .command('detach <label> <name>')
    .description('delete an attached file')
    .option('-y, --yes', 'do not ask')
    .action(async (label: string, name: string, opts: { yes?: boolean }) => {
      const vault = await openVault(`detach a file from "${label}"`);
      const project = await findProject(vault.api, projectOf());
      const meta = await findSecret(vault.api, project, label);
      const attachment = await findAttachment(vault, project, meta.id, name);
      if (!opts.yes && !(await confirm(`Delete "${name}" from "${label}"?`)))
        throw new CliError('not deleted');
      await vault.removeAttachment(project, meta.id, attachment.id);
      info(`Deleted "${name}" from "${label}".`);
    });

  secret
    .command('generate [length]')
    .description('print a random password without storing it')
    .action((length?: string) => emit(generatePassword(length ? Number(length) : undefined)));

  // --- environment files ----------------------------------------------------

  const env = program.command('env').description('environment variable sets');

  env
    .command('push <file>')
    .description('encrypt a .env file into the project ("-" reads standard input)')
    .option('-l, --label <label>', 'label to store it under', 'env')
    .option('--merge', 'keep variables that are not in the file')
    .action(async (file: string, opts: { label: string; merge?: boolean }) => {
      const values = parseDotenv(file === '-' ? await readStdin() : readFileSync(file, 'utf8'));
      if (Object.keys(values).length === 0) throw new CliError('the file defines no variables');
      const vault = await openVault(`save env "${opts.label}"`);
      const project = await findProject(vault.api, projectOf());
      const result = await upsert(vault, project, opts.label, 'env', (existing) => ({
        fields: opts.merge ? { ...existing?.payload.fields, ...values } : values,
        notes: existing?.payload.notes,
      }));
      info(
        `${result === 'created' ? 'Created' : 'Updated'} "${opts.label}" with ${Object.keys(values).length} variable(s).`,
      );
    });

  env
    .command('pull')
    .description('decrypt an environment set as .env text')
    .option('-l, --label <label>', 'label to read', 'env')
    .option('-o, --output <file>', 'write to a file readable only by you')
    .action(async (opts: { label: string; output?: string }) => {
      const vault = await openVault(`show env "${opts.label}"`);
      const project = await findProject(vault.api, projectOf());
      const meta = await findSecret(vault.api, project, opts.label);
      const text = formatDotenv((await vault.readSecret(project, meta.id)).payload.fields);
      if (opts.output) {
        writePrivate(opts.output, text);
        info(`Wrote ${opts.output}.`);
      } else {
        emit(text);
      }
    });

  program
    .command('run')
    .description('run a command with the project environment injected: crypwt run -- npm start')
    .option('-l, --label <label>', 'environment set to inject (default: every env secret)', collect)
    .argument('<command...>')
    .action(async (command: string[], opts: { label?: string[] }) => {
      const vault = await openVault(`run ${command.join(' ')} with your env`);
      const project = await findProject(vault.api, projectOf());
      const all = await vault.readAll(project, 'env');
      const chosen = opts.label
        ? opts.label.map((label) => {
            const found = all.find((s) => s.label === label);
            if (!found) throw new CliError(`no env secret "${label}" in "${project.name}"`);
            return found;
          })
        : all;
      if (chosen.length === 0) throw new CliError(`"${project.name}" has no env secrets`);

      const injected: Record<string, string> = {};
      for (const set of chosen) {
        for (const [key, value] of Object.entries(set.payload.fields)) {
          if (isEnvKey(key)) injected[key] = value;
        }
      }
      // Values reach the child through its environment only: never argv, never disk.
      const child = spawn(command[0]!, command.slice(1), {
        stdio: 'inherit',
        env: { ...process.env, ...injected },
      });
      for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP'] as const) {
        process.on(signal, () => child.kill(signal));
      }
      child.on('error', (error) => {
        info(`could not start ${command[0]}: ${error.message}`);
        process.exit(127);
      });
      child.on('exit', (code, signal) => process.exit(code ?? (signal ? 128 : 1)));
    });

  // --- ssh keys ---------------------------------------------------------------

  const ssh = program.command('ssh').description('SSH keys');

  ssh
    .command('add <label> <private-key-file>')
    .description('store an SSH key pair')
    .option('--public <file>', 'public key file (default: <private-key-file>.pub when present)')
    .option('--passphrase', 'also store the passphrase (asked on the terminal)')
    .action(
      async (label: string, file: string, opts: { public?: string; passphrase?: boolean }) => {
        const privateKey = readFileSync(file, 'utf8');
        let key;
        try {
          key = inspectPrivateKey(privateKey);
        } catch (error) {
          if (error instanceof SshKeyError) throw new CliError(`${file}: ${error.message}`);
          throw error;
        }
        const fields: Record<string, string> = { private_key: privateKey };
        try {
          fields.public_key = readFileSync(opts.public ?? `${file}.pub`, 'utf8').trim();
        } catch (error) {
          if (opts.public) throw error;
          // No .pub next to it: store the public half read from the private key, if available.
          if (key.publicKey) fields.public_key = key.publicKey;
        }
        if (opts.passphrase) fields.passphrase = await askHidden('Key passphrase: ');
        else if (key.encrypted) {
          info('This key is passphrase-protected; add --passphrase to store the passphrase too.');
        }
        const vault = await openVault(`save SSH key "${label}"`);
        const project = await findProject(vault.api, projectOf());
        const result = await upsert(vault, project, label, 'ssh_key', () => ({ fields }));
        info(
          `${result === 'created' ? 'Stored' : 'Updated'} SSH key "${label}" ` +
            `(${key.label}${key.fingerprint ? `, ${key.fingerprint}` : ''}).`,
        );
      },
    );

  ssh
    .command('get <label>')
    .description('decrypt an SSH key')
    .option('-o, --output <file>', 'write the private key to a file readable only by you')
    .option('--public', 'print the public key instead')
    .action(async (label: string, opts: { output?: string; public?: boolean }) => {
      const vault = await openVault(`show SSH key "${label}"`);
      const project = await findProject(vault.api, projectOf());
      const meta = await findSecret(vault.api, project, label);
      const { fields } = (await vault.readSecret(project, meta.id)).payload;
      if (opts.public) {
        if (!fields.public_key) throw new CliError(`"${label}" has no public key stored`);
        return emit(`${fields.public_key}\n`);
      }
      if (!fields.private_key) throw new CliError(`"${label}" is not an SSH key`);
      const summary = sshKeySummary(fields);
      if (summary) {
        info(`${summary.label}${summary.fingerprint ? ` ${summary.fingerprint}` : ''}`);
      }
      if (opts.output) {
        writePrivate(opts.output, fields.private_key);
        if (fields.public_key) writeFileSync(`${opts.output}.pub`, `${fields.public_key}\n`);
        info(`Wrote ${opts.output}.`);
      } else {
        emit(fields.private_key);
      }
    });

  // --- one-time codes ---------------------------------------------------------

  const mfaCodes = program.command('totp').description('MFA codes stored in the project');

  mfaCodes
    .command('add <label> [seed]')
    .description('store an authenticator seed or otpauth:// URI (asked on the terminal if omitted)')
    .action(async (label: string, seed?: string) => {
      const value = seed ?? (await askHidden('Secret or otpauth URI: '));
      parseTotp(value);
      const vault = await openVault(`save MFA seed "${label}"`);
      const project = await findProject(vault.api, projectOf());
      const result = await upsert(vault, project, label, 'totp', () => ({
        fields: { seed: value.trim() },
      }));
      info(`${result === 'created' ? 'Stored' : 'Updated'} MFA seed "${label}".`);
    });

  mfaCodes
    .command('code <label>')
    .alias('get')
    .description('print the current code')
    .action(async (label: string) => {
      const vault = await openVault(`show the MFA code for "${label}"`);
      const project = await findProject(vault.api, projectOf());
      const meta = await findSecret(vault.api, project, label);
      const { fields } = (await vault.readSecret(project, meta.id)).payload;
      if (!fields.seed) throw new CliError(`"${label}" is not an MFA seed`);
      const config = parseTotp(fields.seed);
      emit(totp(config));
      info(`valid for ${totpSecondsRemaining(config.period)}s`);
    });
}
