import { createInterface } from 'node:readline/promises';
import {
  initPick,
  parseTerminalKeys,
  pickHelp,
  pickKey,
  pickRows,
  screenRows,
  type PickItem,
  type PickState,
} from './picker';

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
  /** Shows a list and resolves with the indexes chosen: one, or several when `multi`. */
  pick(title: string, items: PickItem[], multi: boolean, initial?: number): Promise<number[]>;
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
  pick(title, items, multi, initial = 0) {
    if (!terminalIo.interactive()) return Promise.reject(noTerminal(title));
    return new Promise((resolve, reject) => {
      const { stdin, stderr } = process;
      let state: PickState = initPick(items, multi, initial);
      let drawn = 0;
      const draw = () => {
        const { rows, total, above, below } = pickRows(state);
        const lines = [
          `\u001b[1m${title}\u001b[0m${state.filter ? `  \u001b[2mfilter:\u001b[0m ${state.filter}` : ''}`,
          above ? `\u001b[2m  ↑ ${above} more\u001b[0m` : '',
          ...rows.map(({ item, active, chosen }) => {
            const mark = multi ? (chosen ? '◉ ' : '○ ') : '';
            const text = `${active ? '❯' : ' '} ${mark}${item.label}${item.hint ? `  \u001b[2m${item.hint}\u001b[0m` : ''}`;
            return active ? `\u001b[36m${text}\u001b[0m` : text;
          }),
          total === 0 ? '\u001b[2m  nothing matches\u001b[0m' : '',
          below ? `\u001b[2m  ↓ ${below} more\u001b[0m` : '',
          `\u001b[2m${pickHelp(multi)}${multi && state.chosen.size ? ` · ${state.chosen.size} selected` : ''}\u001b[0m`,
        ].filter((line) => line !== '');
        if (drawn) stderr.write(`\u001b[${drawn}F\u001b[J`);
        stderr.write(`${lines.join('\n')}\n`);
        drawn = screenRows(lines, stderr.columns);
      };
      const finish = (result: number[] | Error) => {
        stdin.setRawMode(false);
        stdin.pause();
        stdin.off('data', onData);
        if (drawn) stderr.write(`\u001b[${drawn}F\u001b[J`);
        if (result instanceof Error) return reject(result);
        stderr.write(
          `${title} \u001b[36m${result.map((i) => items[i]!.label).join(', ')}\u001b[0m\n`,
        );
        resolve(result);
      };
      const onData = (chunk: string) => {
        for (const key of parseTerminalKeys(chunk)) {
          if (key === 'interrupt') return finish(new CliError('cancelled', 130));
          const result = pickKey(state, key);
          if (!result.done) {
            state = result.state;
            continue;
          }
          return finish('cancelled' in result ? new CliError('cancelled', 130) : result.indexes);
        }
        draw();
      };
      stdin.setRawMode(true);
      stdin.resume();
      stdin.setEncoding('utf8');
      stdin.on('data', onData);
      draw();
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

export interface Choice<T> extends PickItem {
  value: T;
}

/** One of `choices`, picked with the arrow keys. A single choice is taken without asking. */
export async function select<T>(title: string, choices: Choice<T>[], initial = 0): Promise<T> {
  if (choices.length === 0) throw new CliError(`nothing to choose for: ${title}`);
  if (choices.length === 1) return choices[0]!.value;
  const [index] = await io.pick(title, choices, false, initial);
  return choices[index!]!.value;
}

/** Any number of `choices`, ticked with space. */
export async function selectMany<T>(title: string, choices: Choice<T>[]): Promise<T[]> {
  if (choices.length === 0) throw new CliError(`nothing to choose for: ${title}`);
  return (await io.pick(title, choices, true)).map((i) => choices[i]!.value);
}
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
