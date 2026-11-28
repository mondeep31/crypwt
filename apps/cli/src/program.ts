import { Command } from 'commander';
import { registerAccountCommands } from './commands/account';
import { registerAdminCommands } from './commands/admin';
import { registerHealthCommands } from './commands/health';
import { registerNotificationCommands } from './commands/notifications';
import { registerOrgCommands } from './commands/orgs';
import { registerProjectCommands } from './commands/projects';
import { registerSecretCommands } from './commands/secrets';
import { registerQuickCommands } from './commands/quick';
import { registerMcpCommand } from './commands/mcp';
import { registerTransferCommands } from './commands/transfer';
import { registerUpdateCommand } from './commands/update';
import { VERSION } from './version';

export { VERSION };

/**
 * The full command tree. Commander keeps parse state on the instances, so the interactive
 * shell builds a fresh tree for every line it runs.
 */
export function createProgram(): Command {
  const program = new Command();

  program
    .name('crypwt')
    .description(
      'Command line client for a crypwt vault. Secrets are decrypted on this machine only.',
    )
    .version(VERSION)
    .option('-p, --project <name>', 'act on this project instead of the selected one')
    .enablePositionalOptions()
    .showHelpAfterError('(run with --help for usage)');

  registerAccountCommands(program);
  registerOrgCommands(program);
  registerProjectCommands(program);
  registerSecretCommands(program);
  registerQuickCommands(program);
  registerMcpCommand(program);
  registerHealthCommands(program);
  registerTransferCommands(program);
  registerUpdateCommand(program);
  registerNotificationCommands(program);
  registerAdminCommands(program);

  // `run` passes everything after it to the child untouched.
  program.commands.find((command) => command.name() === 'run')?.passThroughOptions();
  return program;
}
