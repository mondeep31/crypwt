/* global process, URL, console */
// The CLI's version: <major>.<minor> from package.json, and as the patch number the count of
// commits that changed the CLI or the packages bundled into it. Every such change therefore
// yields a new, higher version without anyone bumping it by hand.
//
//   node scripts/version.mjs   ->  0.1.42
// CRYPWT_VERSION overrides it (the web image gets it as a build argument, having no .git).
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../../..', import.meta.url));
/** Everything that ends up in the CLI bundle. */
export const CLI_PATHS = ['apps/cli', 'packages/crypto', 'packages/shared'];

export function cliVersion() {
  if (process.env.CRYPWT_VERSION) return process.env.CRYPWT_VERSION;
  const base = JSON.parse(
    readFileSync(fileURLToPath(new URL('../package.json', import.meta.url)), 'utf8'),
  ).version;
  try {
    const count = execFileSync('git', ['rev-list', '--count', 'HEAD', '--', ...CLI_PATHS], {
      cwd: root,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    const [major, minor] = base.split('.');
    return `${major}.${minor}.${Number(count)}`;
  } catch {
    // No git (e.g. a Docker build context): fall back to package.json.
    return base;
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  console.log(cliVersion());
}
