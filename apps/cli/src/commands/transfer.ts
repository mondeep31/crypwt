import { ExportPasswordError } from '@crypwt/crypto';
import {
  detectFormat,
  EXPORT_FILE_EXTENSION,
  IMPORT_FORMATS,
  IMPORT_FORMAT_NAMES,
  isEncryptedExportText,
  parseImport,
  prepareItems,
  sealExport,
  secretsToCsv,
  type ImportFormat,
  type ImportItem,
  type ImportResult,
  type Project,
  type Vault,
} from '@crypwt/shared';
import type { Command } from 'commander';
import { readFileSync } from 'node:fs';
import {
  askHidden,
  CliError,
  confirm,
  info,
  out,
  progress as showProgress,
  table,
} from '../prompt';
import { findOrg, findProject, openVault } from '../session';
import { writePrivate } from './secrets';

/** Shorter export passwords are refused: the file is only as strong as this password. */
const MIN_EXPORT_PASSWORD = 10;

/** `CRYPWT_EXPORT_PASSWORD` allows unattended use; otherwise the terminal is asked. */
async function exportPassword(twice: boolean): Promise<string> {
  const fromEnv = process.env.CRYPWT_EXPORT_PASSWORD;
  if (fromEnv) return fromEnv;
  const password = await askHidden('Export password: ');
  if (!twice) return password;
  if (password.length < MIN_EXPORT_PASSWORD) {
    throw new CliError(`use an export password of at least ${MIN_EXPORT_PASSWORD} characters`);
  }
  if ((await askHidden('Repeat export password: ')) !== password) {
    throw new CliError('the passwords do not match');
  }
  return password;
}

function progressOf(label: string) {
  return (done: number, total: number) => {
    showProgress(`${label} ${done}/${total}`);
    if (done === total) showProgress(null);
  };
}

function summary(items: ImportItem[], showProject: boolean): string {
  const rows = items.map((item) => [
    ...(showProject ? [item.project ?? ''] : []),
    item.label,
    item.type,
    (item.payload.tags ?? []).join(', '),
    item.attachments?.length ? String(item.attachments.length) : '',
  ]);
  return table(rows, [...(showProject ? ['PROJECT'] : []), 'LABEL', 'TYPE', 'TAGS', 'FILES']);
}

function report(project: Project, result: ImportResult): void {
  info(`Imported ${result.created} secret(s) into "${project.name}".`);
  if (result.skipped.length > 0) {
    info(`${result.skipped.length} problem(s):`);
    info(table(result.skipped.map((s) => [s.label, s.reason])));
  }
}

async function readItems(file: string, from?: string): Promise<ImportItem[]> {
  let text: string;
  try {
    text = readFileSync(file, 'utf8');
  } catch {
    throw new CliError(`cannot read ${file}`);
  }
  if (from && !IMPORT_FORMATS.includes(from as ImportFormat)) {
    throw new CliError(`--from must be one of: ${IMPORT_FORMATS.join(', ')}`);
  }
  const format = (from as ImportFormat | undefined) ?? detectFormat(file, text);
  if (!format) {
    throw new CliError(
      `cannot tell the format of ${file}; pass --from ${IMPORT_FORMATS.join('|')}`,
    );
  }
  info(`Reading ${file} as ${IMPORT_FORMAT_NAMES[format]}.`);
  const password =
    format === 'crypwt' && isEncryptedExportText(text) ? await exportPassword(false) : undefined;
  try {
    return await parseImport(format, text, password);
  } catch (error) {
    if (error instanceof ExportPasswordError) throw new CliError(error.message);
    throw error;
  }
}

/** Projects this account can decrypt: not "manage only", and holding the key. */
const readable = (p: Project) =>
  p.access === 'member' && p.status === 'active' && p.wrappedProjectKey !== null;

export function registerTransferCommands(program: Command): void {
  const projectOf = () => program.opts<{ project?: string }>().project;

  program
    .command('import <file>')
    .description('import secrets from another password manager or a crypwt export, on this device')
    .option('--from <format>', IMPORT_FORMATS.join(' | ') + ' (default: detected)')
    .option('--dry-run', 'show what would be created, change nothing')
    .option('--all-projects', 'crypwt exports: recreate each exported project in the organization')
    .option('-o, --org <name>', 'organization for --all-projects (default: the selected one)')
    .option('-y, --yes', 'do not ask')
    .action(
      async (
        file: string,
        opts: {
          from?: string;
          dryRun?: boolean;
          allProjects?: boolean;
          org?: string;
          yes?: boolean;
        },
      ) => {
        const items = await readItems(file, opts.from);
        if (items.length === 0) throw new CliError('the file holds nothing to import');
        const multi = new Set(items.map((i) => i.project)).size > 1;
        if (opts.allProjects && !items.every((i) => i.project)) {
          throw new CliError('--all-projects works with crypwt exports only');
        }

        const vault = await openVault('import secrets');
        if (opts.allProjects) {
          const org = await findOrg(vault.api, opts.org);
          const groups = new Map<string, ImportItem[]>();
          for (const item of items) {
            groups.set(item.project!, [...(groups.get(item.project!) ?? []), item]);
          }
          out(summary(items, true));
          if (opts.dryRun) {
            info(`Dry run: ${items.length} secret(s), ${groups.size} project(s); nothing changed.`);
            return;
          }
          if (
            !opts.yes &&
            !(await confirm(`Import into ${groups.size} project(s) in ${org.name}?`))
          ) {
            throw new CliError('nothing imported');
          }
          const { projects } = await vault.api.projects.list(org.id);
          for (const [name, group] of groups) {
            // An existing project of the same name is added to; labels are kept apart.
            const target =
              projects.find((p) => p.name === name && readable(p)) ??
              (await vault.createProject(org.id, name));
            report(target, await vault.importItems(target, group, progressOf(name)));
          }
          return;
        }

        const project = await findProject(vault.api, projectOf());
        const { secrets } = await vault.api.secrets.list(project.id);
        const prepared = prepareItems(
          items,
          secrets.map((s) => s.label),
        );
        out(summary(prepared, multi));
        if (opts.dryRun) {
          info(`Dry run: ${prepared.length} secret(s) into "${project.name}"; nothing changed.`);
          return;
        }
        if (
          !opts.yes &&
          !(await confirm(`Import ${prepared.length} secret(s) into "${project.name}"?`))
        ) {
          throw new CliError('nothing imported (pass -y when there is no terminal)');
        }
        report(project, await vault.importItems(project, items, progressOf('Importing')));
      },
    );

  program
    .command('export')
    .description('write projects to a password-encrypted .cwtx file, decrypted on this device')
    .requiredOption('-o, --output <file>', `file to write (e.g. backup${EXPORT_FILE_EXTENSION})`)
    .option('--all', 'every project you can read in the organization')
    .option('--org <name>', 'organization for --all (default: the selected one)')
    .option('--format <format>', 'cwtx | csv', 'cwtx')
    .option('--unencrypted', 'required with --format csv: the file holds every value in the clear')
    .option('-f, --force', 'overwrite an existing file')
    .option('-y, --yes', 'do not ask')
    .action(
      async (opts: {
        output: string;
        all?: boolean;
        org?: string;
        format: string;
        unencrypted?: boolean;
        force?: boolean;
        yes?: boolean;
      }) => {
        if (opts.format !== 'cwtx' && opts.format !== 'csv') {
          throw new CliError('--format must be cwtx or csv');
        }
        if (opts.format === 'csv' && !opts.unencrypted) {
          throw new CliError(
            'a CSV export is not encrypted; pass --unencrypted to confirm you want that',
          );
        }
        const vault = await openVault('export secrets to a file');
        const projects = await chooseProjects(vault, opts.all === true, opts.org, projectOf());

        let content: string;
        if (opts.format === 'csv') {
          info('WARNING: the CSV file will hold every password and key in plain text.');
          info('Anyone or anything that can read the file can read them. Delete it after use.');
          if (!opts.yes && !(await confirm('Write an unencrypted CSV?'))) {
            throw new CliError('nothing exported');
          }
          const all = [];
          for (const project of projects) all.push(...(await vault.readAll(project)));
          content = secretsToCsv(all);
        } else {
          const password = await exportPassword(true);
          const data = await vault.exportProjects(projects, progressOf('Exporting'));
          content = JSON.stringify(await sealExport(data, password));
        }
        try {
          writePrivate(opts.output, content, opts.force === true);
        } catch (error) {
          if ((error as NodeJS.ErrnoException).code === 'EEXIST') {
            throw new CliError(`${opts.output} already exists; pass --force to overwrite`);
          }
          throw error;
        }
        const count =
          projects.length === 1 ? `"${projects[0]!.name}"` : `${projects.length} projects`;
        info(`Exported ${count} to ${opts.output} (readable only by you).`);
      },
    );
}

async function chooseProjects(
  vault: Vault,
  all: boolean,
  org: string | undefined,
  project: string | undefined,
): Promise<Project[]> {
  if (!all) {
    const one = await findProject(vault.api, project);
    if (!readable(one)) throw new CliError(`you cannot read the secrets of "${one.name}"`);
    return [one];
  }
  const target = await findOrg(vault.api, org);
  const { projects } = await vault.api.projects.list(target.id);
  const chosen = projects.filter(readable);
  if (chosen.length === 0) throw new CliError(`no project in ${target.name} that you can read`);
  return chosen;
}
