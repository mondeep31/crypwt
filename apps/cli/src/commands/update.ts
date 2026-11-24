import type { Command } from 'commander';
import { spawn } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { CliError, info, interactive } from '../prompt';
import { apiUrl } from '../session';
import { configDir } from '../store';
import { isNewer, VERSION } from '../version';

/** The site that serves this CLI: the API URL without its /api suffix. */
export function serverOrigin(): string {
  return apiUrl().replace(/\/api$/, '');
}

/** The version the server currently hands out, from /cli/version.txt. */
export async function latestVersion(timeoutMs = 10_000): Promise<string> {
  const response = await fetch(`${serverOrigin()}/cli/version.txt`, {
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!response.ok) throw new CliError(`the server has no CLI to update from (${response.status})`);
  const version = (await response.text()).trim();
  if (!/^\d+\.\d+\.\d+/.test(version)) throw new CliError('the server sent an invalid version');
  return version;
}

function install(origin: string): Promise<void> {
  return new Promise((resolve, reject) => {
    const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm';
    const child = spawn(
      npm,
      ['install', '-g', '--no-fund', '--no-audit', `${origin}/cli/crypwt.tgz`],
      { stdio: 'inherit' },
    );
    child.on('error', (error) => reject(new CliError(`could not run npm: ${error.message}`)));
    child.on('exit', (code) =>
      code === 0 ? resolve() : reject(new CliError(`npm install failed (exit ${code})`)),
    );
  });
}

export function registerUpdateCommand(program: Command): void {
  program
    .command('update')
    .description('install the newest CLI from your server')
    .option('--check', 'only say whether a newer version exists')
    .option('-f, --force', 'reinstall even when already up to date')
    .action(async (opts: { check?: boolean; force?: boolean }) => {
      const latest = await latestVersion();
      rememberCheck(latest);
      const newer = isNewer(latest, VERSION);
      if (opts.check) {
        info(
          newer
            ? `crypwt ${latest} is available (you have ${VERSION}).`
            : `crypwt ${VERSION} is up to date.`,
        );
        return;
      }
      if (!newer && !opts.force) {
        info(`crypwt ${VERSION} is up to date.`);
        return;
      }
      info(`Updating crypwt ${VERSION} -> ${latest} from ${serverOrigin()} ...`);
      await install(serverOrigin());
      info(`Updated to ${latest}.`);
    });
}

// --- background check ---------------------------------------------------------

const CHECK_EVERY_MS = 24 * 60 * 60_000;
const checkFile = () => join(configDir(), 'update-check.json');

interface CheckState {
  checkedAt: number;
  latest: string;
}

function readCheck(): CheckState | null {
  try {
    return JSON.parse(readFileSync(checkFile(), 'utf8')) as CheckState;
  } catch {
    return null;
  }
}

function rememberCheck(latest: string): void {
  try {
    if (!existsSync(configDir())) return;
    writeFileSync(checkFile(), JSON.stringify({ checkedAt: Date.now(), latest }), { mode: 0o600 });
  } catch {
    // Not worth failing a command over.
  }
}

/**
 * Tells a person at a terminal when the server has a newer CLI. It looks at most once a day,
 * waits briefly, and stays silent for scripts and pipes. CRYPWT_NO_UPDATE_CHECK turns it off.
 */
export async function updateNotice(): Promise<void> {
  if (process.env.CRYPWT_NO_UPDATE_CHECK || !interactive() || VERSION.endsWith('-dev')) return;
  try {
    let state = readCheck();
    if (!state || Date.now() - state.checkedAt > CHECK_EVERY_MS) {
      const latest = await latestVersion(1_500);
      rememberCheck(latest);
      state = { checkedAt: Date.now(), latest };
    }
    if (isNewer(state.latest, VERSION)) {
      info(`\ncrypwt ${state.latest} is available (you have ${VERSION}). Run: crypwt update`);
    }
  } catch {
    // Offline, or an old server without /cli: say nothing.
  }
}
