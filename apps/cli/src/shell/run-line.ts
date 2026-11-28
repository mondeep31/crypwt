import { CommanderError, type Command } from 'commander';
import { CliError, info, out } from '../prompt';
import { createProgram } from '../program';
import { tokenize } from './tokenize';

export type LineResult = 'exit' | 'clear' | 'done';

/** Commands that cannot run inside the shell, with the reason shown instead. */
const OUTSIDE_ONLY: Record<string, string> = {
  run: '`crypwt run` hands the terminal to another program; run it outside the shell',
  mcp: '`crypwt mcp` is started by an agent over stdio; add it to your agent instead',
};

function configure(command: Command): void {
  command.exitOverride();
  command.configureOutput({
    writeOut: (text) => out(text.replace(/\n$/, '')),
    writeErr: (text) => info(text.replace(/\n$/, '')),
  });
  for (const sub of command.commands) configure(sub);
}

/**
 * Runs one line of the shell through a fresh command tree. A leading `/` is optional.
 * Errors other than commander's own (already printed) are thrown for the caller to show.
 */
export async function runLine(line: string): Promise<LineResult> {
  const words = tokenize(line.trim());
  if (words.length === 0) return 'done';
  words[0] = words[0]!.replace(/^\//, '');
  if (words[0] === '') words.shift();
  const [first] = words;
  if (!first) return 'done';
  if (first === 'exit' || first === 'quit') return 'exit';
  if (first === 'clear') return 'clear';
  const blocked = OUTSIDE_ONLY[first];
  if (blocked) throw new CliError(blocked);

  const program = createProgram();
  configure(program);
  try {
    await program.parseAsync(words, { from: 'user' });
  } catch (error) {
    // Help, version and usage errors are already printed by commander.
    if (error instanceof CommanderError) return 'done';
    throw error;
  }
  return 'done';
}
