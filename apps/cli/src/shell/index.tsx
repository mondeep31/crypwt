import { render } from 'ink';
import { createProgram } from '../program';
import { Shell } from './app';
import { commandTree } from './complete';
import { loadValues, readStatus } from './data';
import { endShellSession, startShellSession } from '../session';
import { runLine } from './run-line';

/** The interactive shell: `crypwt` with no arguments in a terminal. */
export async function startShell(): Promise<void> {
  const commands = commandTree(createProgram()).filter((c) => c.path[0] !== 'run');
  startShellSession();
  const app = render(
    <Shell commands={commands} runLine={runLine} loadValues={loadValues} readStatus={readStatus} />,
    { exitOnCtrlC: false },
  );
  try {
    await app.waitUntilExit();
  } finally {
    endShellSession();
  }
}
