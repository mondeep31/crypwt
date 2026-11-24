import { execFileSync } from 'node:child_process';
import { mkdirSync } from 'node:fs';
import { defineConfig } from 'tsup';
import { cliVersion } from './scripts/version.mjs';

/** The Secure Enclave helper behind Touch ID unlock; macOS only. */
function buildEnclaveHelper(): void {
  if (process.platform !== 'darwin') return;
  mkdirSync('dist/native', { recursive: true });
  try {
    execFileSync(
      'swiftc',
      ['-O', 'native/macos/crypwt-enclave.swift', '-o', 'dist/native/crypwt-enclave'],
      { stdio: 'inherit' },
    );
  } catch {
    console.warn('warning: could not build crypwt-enclave; Touch ID unlock will be unavailable');
  }
}

export default defineConfig({
  entry: ['src/index.ts'],
  format: 'esm',
  target: 'node22',
  platform: 'node',
  clean: true,
  banner: { js: '#!/usr/bin/env node' },
  noExternal: [/^@crypwt\//],
  define: {
    __CRYPWT_VERSION__: JSON.stringify(cliVersion()),
    __CRYPWT_DEFAULT_API_URL__: JSON.stringify(process.env.CRYPWT_DEFAULT_API_URL ?? ''),
  },
  onSuccess: async () => buildEnclaveHelper(),
});
