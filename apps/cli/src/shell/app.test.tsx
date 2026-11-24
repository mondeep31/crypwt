import { render } from 'ink-testing-library';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { askHidden, confirm, out, setIo, terminalIo } from '../prompt';
import { createProgram } from '../program';
import { Shell } from './app';
import { commandTree, type Value, type ValueKind } from './complete';
import type { Status } from './data';
import type { LineResult } from './run-line';

const commands = commandTree(createProgram());
const status: Status = {
  server: 'localhost:3000',
  email: 'alice@example.com',
  org: 'Acme',
  project: 'backend',
  loggedIn: true,
  unlocked: true,
};

const tick = (ms = 30) => new Promise((resolve) => setTimeout(resolve, ms));
const ENTER = '\r';
const TAB = '\t';
const DOWN = '\u001B[B';
const ESC = '\u001B';

const CTRL_C = '\u0003';

function setup(runLine: (line: string) => Promise<LineResult> = async () => 'done') {
  const onExit = vi.fn();
  const loadValues = vi.fn(async (kind: ValueKind): Promise<Value[]> =>
    kind === 'secret'
      ? [
          { value: 'db-root', detail: 'login' },
          { value: 'deploy', detail: 'ssh' },
        ]
      : [],
  );
  const run = vi.fn(runLine);
  const app = render(
    <Shell
      commands={commands}
      runLine={run}
      loadValues={loadValues}
      readStatus={async () => status}
      onExit={onExit}
    />,
  );
  const type = async (text: string) => {
    for (const char of text) {
      app.stdin.write(char);
      await tick(5);
    }
    await tick();
  };
  return { app, run, loadValues, type, onExit, frame: () => app.lastFrame() ?? '' };
}

afterEach(() => void setIo(terminalIo));

describe('shell', () => {
  it('shows the banner and the status line', async () => {
    const { frame } = setup();
    await tick();
    expect(frame()).toContain('alice@example.com · Acme / backend · unlocked · localhost:3000');
    expect(frame()).toContain('/ commands');
  });

  it('opens the command menu on / and narrows it as you type', async () => {
    const { frame, type } = setup();
    await type('/');
    expect(frame()).toContain('/register');
    expect(frame()).toContain('/login');
    await type('secret g');
    expect(frame()).toContain('/secret get');
    expect(frame()).toContain('/secret generate');
    expect(frame()).not.toContain('/secret list');
  });

  it('completes with enter, then fetches labels for the argument', async () => {
    const { frame, type, run, loadValues } = setup();
    await type('/secret ge');
    await type(ENTER);
    expect(run).not.toHaveBeenCalled();
    expect(frame()).toContain('/secret get ');
    await tick(50);
    expect(loadValues).toHaveBeenCalledWith('secret', undefined);
    expect(frame()).toContain('db-root');
    await type(DOWN);
    await type(TAB);
    expect(frame()).toContain('/secret get deploy');
    await type(ENTER);
    expect(run).toHaveBeenCalledWith('/secret get deploy');
  });

  it('runs a line, shows its output, and recalls it with the up arrow', async () => {
    const { frame, type, run } = setup(async () => {
      out('hunter2');
      return 'done';
    });
    await type('/secret get db-root');
    await type(ESC);
    await type(ENTER);
    await tick();
    expect(run).toHaveBeenCalledWith('/secret get db-root');
    expect(frame()).toContain('hunter2');
    await type('\u001B[A');
    expect(frame()).toContain('› /secret get db-root');
  });

  it('asks hidden questions in the input box and masks the answer', async () => {
    let answer = '';
    let confirmed: boolean | undefined;
    const { frame, type } = setup(async () => {
      answer = await askHidden('Master password: ');
      confirmed = await confirm('Hand over the key?');
      return 'done';
    });
    await type('/unlock');
    await type(ESC);
    await type(ENTER);
    expect(frame()).toContain('Master password:');
    await type('s3cret');
    expect(frame()).toContain('••••••');
    expect(frame()).not.toContain('s3cret');
    await type(ENTER);
    expect(frame()).toContain('Hand over the key? [y/N]');
    await type('y');
    await type(ENTER);
    expect(answer).toBe('s3cret');
    expect(confirmed).toBe(true);
  });

  it('runs a line whose Enter arrives in the same chunk as its text, as in a paste', async () => {
    let answer = '';
    const { app, run } = setup(async () => {
      answer = await askHidden('Master password: ');
      return 'done';
    });
    app.stdin.write('/unlock\r');
    await tick(60);
    expect(run).toHaveBeenCalledWith('/unlock');
    app.stdin.write('pw\r');
    await tick(60);
    expect(answer).toBe('pw');
  });

  it('shows errors from a command and keeps going', async () => {
    const { frame, type } = setup(async () => {
      throw new Error('no project "nope", run: crypwt project list');
    });
    await type('/project use nope');
    await type(ESC);
    await type(ENTER);
    expect(frame()).toContain('error: no project "nope", run: /project list');
    expect(frame()).toContain('›');
  });

  describe('ctrl+c', () => {
    it('leaves at once on an empty line', async () => {
      const { type, onExit } = setup();
      await type(CTRL_C);
      expect(onExit).toHaveBeenCalledTimes(1);
    });

    it('clears the line first, then leaves on the second press', async () => {
      const { type, onExit, frame } = setup();
      await type('secret li');
      await type(CTRL_C);
      expect(onExit).not.toHaveBeenCalled();
      expect(frame()).not.toContain('secret li');
      expect(frame()).toContain('press ctrl+c again to exit');
      await type(CTRL_C);
      expect(onExit).toHaveBeenCalledTimes(1);
    });

    it('forgets the first press once you type again', async () => {
      const { type, onExit, frame } = setup();
      await type('abc');
      await type(CTRL_C);
      await type('x');
      expect(frame()).not.toContain('press ctrl+c again');
      await type(CTRL_C);
      expect(onExit).not.toHaveBeenCalled();
    });

    it('needs two presses while a command runs', async () => {
      let finish: (result: LineResult) => void = () => undefined;
      const { type, onExit, frame } = setup(
        () => new Promise<LineResult>((resolve) => (finish = resolve)),
      );
      await type(`/whoami${ENTER}`);
      await type(CTRL_C);
      expect(onExit).not.toHaveBeenCalled();
      expect(frame()).toContain('press ctrl+c again to exit');
      await type(CTRL_C);
      expect(onExit).toHaveBeenCalledTimes(1);
      finish('done');
    });
  });
});
