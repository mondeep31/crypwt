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

/**
 * Where commands read and write. The default is the terminal; the interactive shell swaps
 * in its own so output lands in its transcript and questions appear in its input box.
 */
export interface Io {
  /** Whether a person is there to answer questions. */
  interactive(): boolean;
  /** A line for stdout: values, tables, anything a pipe should get. */
  out(text: string): void;
  /** A line for stderr: status and progress messages. */
  info(text: string): void;
  /** A value printed as is (stdout gets no added newline when piped). */
  value(text: string): void;
  /** A progress line that replaces itself; null ends it. */
  progress(text: string | null): void;
  ask(question: string): Promise<string>;
  askHidden(question: string): Promise<string>;
  readStdin(): Promise<string>;
}

const noTerminal = (question: string) =>
  new CliError(`${question.replace(/[: ]+$/, '')} is required (no terminal to ask)`);

export const terminalIo: Io = {
  interactive: () => Boolean(process.stdin.isTTY && process.stderr.isTTY),
  out: (text) => void process.stdout.write(`${text}\n`),
  info: (text) => void process.stderr.write(`${text}\n`),
  value: (text) =>
    void process.stdout.write(process.stdout.isTTY && !text.endsWith('\n') ? `${text}\n` : text),
  progress: (text) => {
    if (!process.stderr.isTTY) return;
    process.stderr.write(text === null ? '\n' : `\r${text}`);
  },
  /** Prompts go to stderr so stdout stays clean for values and pipes. */
  async ask(question) {
    if (!terminalIo.interactive()) throw noTerminal(question);
    const rl = createInterface({ input: process.stdin, output: process.stderr });
    try {
      return (await rl.question(question)).trim();
    } finally {
      rl.close();
    }
  },
  /** Reads a line without echoing it. */
  askHidden(question) {
    if (!terminalIo.interactive()) return Promise.reject(noTerminal(question));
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
  },
  async readStdin() {
    const chunks: Buffer[] = [];
    for await (const chunk of process.stdin) chunks.push(chunk as Buffer);
    return Buffer.concat(chunks).toString('utf8');
  },
};

let io: Io = terminalIo;

/** Replaces the current Io and returns the previous one. */
export function setIo(next: Io): Io {
  const previous = io;
  io = next;
  return previous;
}

export const interactive = () => io.interactive();
export const ask = (question: string) => io.ask(question);
export const askHidden = (question: string) => io.askHidden(question);
export const readStdin = () => io.readStdin();
export const writeValue = (text: string) => io.value(text);
export const progress = (text: string | null) => io.progress(text);

export async function confirm(question: string): Promise<boolean> {
  if (!interactive()) return false;
  return /^y(es)?$/i.test(await ask(`${question} [y/N] `));
}

/** `CRYPWT_PASSWORD` allows unattended use; otherwise the terminal is asked. */
export async function masterPassword(label = 'Master password: '): Promise<string> {
  return process.env.CRYPWT_PASSWORD ?? askHidden(label);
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

export const info = (message: string) => io.info(message);
export const out = (message: string) => io.out(message);
