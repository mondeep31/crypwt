/* global process, URL, console */
// Builds the Touch ID helper on macOS. Never fails the install: without it the CLI asks for
// the master password instead of Touch ID.
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

if (process.platform === 'darwin') {
  const source = fileURLToPath(new URL('../native/macos/crypwt-enclave.swift', import.meta.url));
  const target = fileURLToPath(new URL('../dist/native/crypwt-enclave', import.meta.url));
  const swift = spawnSync('swiftc', ['--version'], { stdio: 'ignore' });
  if (swift.status !== 0) {
    console.warn(
      'crypwt: Touch ID unlock needs the Xcode command line tools (xcode-select --install);\n' +
        'until then the CLI asks for your master password. Reinstall afterwards to enable it.',
    );
  } else if (existsSync(source)) {
    mkdirSync(fileURLToPath(new URL('../dist/native/', import.meta.url)), { recursive: true });
    const built = spawnSync('swiftc', ['-O', source, '-o', target], { stdio: 'ignore' });
    if (built.status !== 0)
      console.warn(
        'crypwt: could not build the Touch ID helper; using the master password instead.',
      );
  }
}
