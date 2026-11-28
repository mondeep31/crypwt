import { describe, expect, it } from 'vitest';
import { initPick, parseTerminalKeys, pickKey, type PickKey, type PickState } from './picker';

const items = ['DB_URL', 'STRIPE_KEY', 'REDIS_URL', 'stripe-login'].map((label) => ({ label }));

function press(state: PickState, ...keys: PickKey[]) {
  let s = state;
  for (const key of keys) {
    const r = pickKey(s, key);
    if (r.done) return r;
    s = r.state;
  }
  return { done: false as const, state: s };
}

describe('picker', () => {
  it('ticks several with space and returns them in list order', () => {
    const r = press(initPick(items, true), 'down', 'down', 'space', 'up', 'up', 'space', 'enter');
    expect(r).toEqual({ done: true, indexes: [0, 2] });
  });

  it('filters by typing, and select-all applies to what is shown', () => {
    const r = press(initPick(items, true), { char: 's' }, { char: 't' }, 'all', 'enter');
    expect(r).toEqual({ done: true, indexes: [1, 3] });
  });

  it('takes the highlighted item in single mode, and wraps around', () => {
    expect(press(initPick(items, false), 'up', 'enter')).toEqual({ done: true, indexes: [3] });
    expect(press(initPick(items, false, 1), 'enter')).toEqual({ done: true, indexes: [1] });
    expect(press(initPick(items, false), 'escape')).toEqual({ done: true, cancelled: true });
  });

  it('reads arrow keys and controls from raw terminal input', () => {
    expect(parseTerminalKeys('\u001b[A\u001b[B a\r\u0003\u0001')).toEqual([
      'up',
      'down',
      'space',
      { char: 'a' },
      'enter',
      'interrupt',
      'all',
    ]);
  });
});
