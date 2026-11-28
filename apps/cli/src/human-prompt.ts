import { execFile } from 'node:child_process';
import { CliError } from './prompt';

/**
 * Asks the person at the desk, not the program on the other end of stdio, for a secret.
 * Used by `crypwt mcp`: the agent drives stdin and stdout, so a passcode typed there would
 * pass through it. A desktop dialog goes straight to the person instead.
 */
export type HumanSecretAsker = (title: string, message: string) => Promise<string>;

/** The result of a dialog: what was typed, or null when it was cancelled. */
function run(file: string, args: string[]): Promise<string | null> {
  return new Promise((resolve, reject) => {
    execFile(file, args, { timeout: 5 * 60_000 }, (error, stdout) => {
      if (!error) return resolve(stdout.replace(/\r?\n$/, ''));
      const code = (error as NodeJS.ErrnoException).code;
      if (code === 'ENOENT') return reject(new CliError(`${file} is not available`));
      // osascript exits 1 on Cancel; zenity exits 1 on Cancel and 5 on timeout.
      resolve(null);
    });
  });
}

/** AppleScript string literal. */
const as = (text: string) => `"${text.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;

async function macDialog(title: string, message: string): Promise<string | null> {
  const script =
    `display dialog ${as(message)} with title ${as(title)} default answer "" ` +
    `with hidden answer buttons {"Cancel", "OK"} default button "OK" cancel button "Cancel" ` +
    `with icon caution\ntext returned of result`;
  return run('osascript', ['-e', script]);
}

async function linuxDialog(title: string, message: string): Promise<string | null> {
  return run('zenity', ['--password', `--title=${title}`, '--timeout=300', `--text=${message}`]);
}

let asker: HumanSecretAsker = async (title, message) => {
  let answer: string | null;
  if (process.platform === 'darwin') answer = await macDialog(title, message);
  else if (process.platform === 'linux' && (process.env.DISPLAY || process.env.WAYLAND_DISPLAY)) {
    answer = await linuxDialog(title, message);
  } else {
    throw new CliError(
      'share links from agents need a desktop prompt (macOS, or Linux with zenity)',
    );
  }
  if (answer === null) throw new CliError('the user declined');
  return answer;
};

export const askHumanSecret: HumanSecretAsker = (title, message) => asker(title, message);

/** For tests: replaces the dialog and returns the previous one. */
export function setHumanSecretAsker(next: HumanSecretAsker): HumanSecretAsker {
  const previous = asker;
  asker = next;
  return previous;
}
