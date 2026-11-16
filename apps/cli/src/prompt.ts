import { createInterface } from 'node:readline/promises';

export class CliError extends Error {
  constructor(
    message: string,
    readonly exitCode = 1,
  ) {
    super(message);
    this.name = 'CliError';
  }
}

export const interactive = () => Boolean(process.stdin.isTTY && process.stderr.isTTY);

/** Prompts go to stderr so stdout stays clean for values and pipes. */
export async function ask(question: string): Promise<string> {
  if (!interactive())
    throw new CliError(`${question.replace(/[: ]+$/, '')} is required (no terminal to ask)`);
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  try {
    return (await rl.question(question)).trim();
  } finally {
    rl.close();
  }
}

/** Reads a line without echoing it. */
export function askHidden(question: string): Promise<string> {
  if (!interactive())
    throw new CliError(`${question.replace(/[: ]+$/, '')} is required (no terminal to ask)`);
  return new Promise((resolve, reject) => {
    const { stdin, stderr } = process;
    stderr.write(question);
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding('utf8');
    let value = '';
    const finish = (error?: Error) => {
      stdin.setRawMode(false);
      stdin.pause();
      stdin.off('data', onData);
      stderr.write('\n');
      if (error) reject(error);
      else resolve(value);
    };
    const onData = (chunk: string) => {
      for (const char of chunk) {
        if (char === '\r' || char === '\n') return finish();
        if (char === '\u0003') return finish(new CliError('cancelled', 130));
        if (char === '\u007f' || char === '\b') value = value.slice(0, -1);
        else if (char >= ' ') value += char;
      }
    };
    stdin.on('data', onData);
  });
}

export async function confirm(question: string): Promise<boolean> {
  if (!interactive()) return false;
  return /^y(es)?$/i.test(await ask(`${question} [y/N] `));
}

/** `CRYPWT_PASSWORD` allows unattended use; otherwise the terminal is asked. */
export async function masterPassword(label = 'Master password: '): Promise<string> {
  return process.env.CRYPWT_PASSWORD ?? askHidden(label);
}

export async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks).toString('utf8');
}

export function table(rows: string[][], header?: string[]): string {
  const all = header ? [header, ...rows] : rows;
  if (all.length === 0) return '';
  const widths = all[0]!.map((_, column) =>
    Math.max(...all.map((row) => (row[column] ?? '').length)),
  );
  return all
    .map((row) =>
      row
        .map((cell, column) => (column === row.length - 1 ? cell : cell.padEnd(widths[column]!)))
        .join('  ')
        .trimEnd(),
    )
    .join('\n');
}

export const info = (message: string) => process.stderr.write(`${message}\n`);
export const out = (message: string) => process.stdout.write(`${message}\n`);
