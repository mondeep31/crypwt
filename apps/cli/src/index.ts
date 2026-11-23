import { CliError } from './prompt';
import { createProgram } from './program';
import { describeError } from './session';

async function main(): Promise<void> {
  // Bare `crypwt` in a terminal opens the interactive shell; anything else runs as before.
  if (process.argv.length <= 2 && process.stdin.isTTY && process.stdout.isTTY) {
    const { startShell } = await import('./shell/index');
    await startShell();
    return;
  }
  await createProgram().parseAsync();
}

main().catch((error: unknown) => {
  process.stderr.write(`error: ${describeError(error)}\n`);
  process.exit(error instanceof CliError ? error.exitCode : 1);
});
