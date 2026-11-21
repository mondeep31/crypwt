import { Command } from 'commander';
import { registerAccountCommands } from './commands/account';
import { registerAdminCommands } from './commands/admin';
import { registerHealthCommands } from './commands/health';
import { registerNotificationCommands } from './commands/notifications';
import { registerOrgCommands } from './commands/orgs';
import { registerProjectCommands } from './commands/projects';
import { registerSecretCommands } from './commands/secrets';
import { registerTransferCommands } from './commands/transfer';
import { CliError } from './prompt';
import { describeError } from './session';

const program = new Command();

program
  .name('crypwt')
  .description(
    'Command line client for a crypwt vault. Secrets are decrypted on this machine only.',
  )
  .version('0.1.0')
  .option('-p, --project <name>', 'act on this project instead of the selected one')
  .enablePositionalOptions()
  .showHelpAfterError('(run with --help for usage)');

registerAccountCommands(program);
registerOrgCommands(program);
registerProjectCommands(program);
registerSecretCommands(program);
registerHealthCommands(program);
registerTransferCommands(program);
registerNotificationCommands(program);
registerAdminCommands(program);

// `run` passes everything after it to the child untouched.
program.commands.find((command) => command.name() === 'run')?.passThroughOptions();

program.parseAsync().catch((error: unknown) => {
  process.stderr.write(`error: ${describeError(error)}\n`);
  process.exit(error instanceof CliError ? error.exitCode : 1);
});
