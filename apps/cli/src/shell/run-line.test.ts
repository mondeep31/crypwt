import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { setIo, terminalIo, type Io } from '../prompt';
import { runLine } from './run-line';

let lines: { kind: 'out' | 'info'; text: string }[];
beforeEach(() => {
  lines = [];
  const io: Io = {
    ...terminalIo,
    interactive: () => false,
    out: (text) => void lines.push({ kind: 'out', text }),
    info: (text) => void lines.push({ kind: 'info', text }),
    value: (text) => void lines.push({ kind: 'out', text }),
  };
  setIo(io);
});
afterEach(() => void setIo(terminalIo));

const text = () => lines.map((l) => l.text).join('\n');

describe('runLine', () => {
  it('handles the shell words itself', async () => {
    expect(await runLine('/exit')).toBe('exit');
    expect(await runLine('quit')).toBe('exit');
    expect(await runLine('/clear')).toBe('clear');
    expect(await runLine('   ')).toBe('done');
    expect(lines).toEqual([]);
  });

  it('prints help through the shell instead of exiting the process', async () => {
    expect(await runLine('/help')).toBe('done');
    expect(text()).toContain('secret');
    lines = [];
    expect(await runLine('/secret get --help')).toBe('done');
    expect(text()).toContain('Usage: crypwt secret get [options] <label>');
  });

  it('reports usage errors and unknown commands without throwing', async () => {
    expect(await runLine('/secret get')).toBe('done');
    expect(text()).toMatch(/missing required argument 'label'/);
    lines = [];
    expect(await runLine('/frobnicate')).toBe('done');
    expect(text()).toMatch(/unknown command 'frobnicate'/);
  });

  it('runs commands on a fresh tree each time, so options do not leak between lines', async () => {
    await runLine('/secret generate 12');
    await runLine('/secret generate 20');
    const values = lines.filter((l) => l.kind === 'out').map((l) => l.text);
    expect(values.map((v) => v.length)).toEqual([12, 20]);
  });

  it('refuses `run`, which needs the terminal', async () => {
    await expect(runLine('/run -- echo hi')).rejects.toThrow(/outside the shell/);
  });
});
