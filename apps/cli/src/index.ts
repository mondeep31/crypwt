import { CliError } from './prompt';
import { updateNotice } from './commands/update';
import { createProgram } from './program';
import { describeError } from './session';

async function main(): Promise<void> {
  // Bare `crypwt` in a terminal opens the interactive shell; anything else runs as before.
  if (process.argv.length <= 2 && process.stdin.isTTY && process.stdout.isTTY) {
    await updateNotice();
    const { startShell } = await import('./shell/index');
    await startShell();
    return;
  }
  await createProgram().parseAsync();
  if (process.argv[2] !== 'update') await updateNotice();
}

main().catch((error: unknown) => {
  process.stderr.write(`error: ${describeError(error)}\n`);
  process.exit(error instanceof CliError ? error.exitCode : 1);
});
