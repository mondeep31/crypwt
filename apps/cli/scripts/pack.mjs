/* global process, URL, console */
// Packs the built CLI into a tarball that `npm install -g <url>` can install on its own.
// The workspace packages are already bundled into dist/, so they are dropped from the
// dependencies; the Touch ID helper is compiled on the user's Mac by postinstall.mjs.
//
//   node scripts/pack.mjs <output-dir>   ->  <output-dir>/crypwt.tgz
import { execFileSync } from 'node:child_process';
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { cliVersion } from './version.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const out = resolve(process.argv[2] ?? join(root, 'release'));
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
// Must match the version built into dist/ (same source, same environment).
const version = cliVersion();

const stage = mkdtempSync(join(tmpdir(), 'crypwt-pack-'));
try {
  cpSync(join(root, 'dist'), join(stage, 'dist'), {
    recursive: true,
    filter: (path) => !path.includes(`${join('dist', 'native')}`),
  });
  cpSync(join(root, 'native'), join(stage, 'native'), { recursive: true });
  mkdirSync(join(stage, 'scripts'));
  cpSync(join(root, 'scripts', 'postinstall.mjs'), join(stage, 'scripts', 'postinstall.mjs'));

  const dependencies = Object.fromEntries(
    Object.entries(pkg.dependencies).filter(([name]) => !name.startsWith('@crypwt/')),
  );
  const published = {
    name: pkg.name,
    version,
    description: pkg.description,
    type: 'module',
    bin: pkg.bin,
    files: ['dist', 'native', 'scripts/postinstall.mjs'],
    engines: { node: '>=22' },
    scripts: { postinstall: 'node scripts/postinstall.mjs' },
    dependencies,
  };
  writeFileSync(join(stage, 'package.json'), `${JSON.stringify(published, null, 2)}\n`);

  mkdirSync(out, { recursive: true });
  const name = execFileSync('npm', ['pack', '--silent', '--pack-destination', out], {
    cwd: stage,
    encoding: 'utf8',
  }).trim();
  renameSync(join(out, name), join(out, 'crypwt.tgz'));
  writeFileSync(join(out, 'version.txt'), `${version}\n`);
  console.log(`packed ${join(out, 'crypwt.tgz')}`);
} finally {
  rmSync(stage, { recursive: true, force: true });
}
