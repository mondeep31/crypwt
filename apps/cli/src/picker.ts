/**
 * A list to choose from with the arrow keys: one item, or several with space. The state
 * and key handling are plain functions, so the terminal and the interactive shell draw the
 * same picker their own way.
 */

export interface PickItem {
  label: string;
  /** Shown dimmed after the label, such as a secret's type. */
  hint?: string;
}

export interface PickState {
  items: PickItem[];
  multi: boolean;
  /** Typed text that narrows the list. */
  filter: string;
  /** Position within the filtered list. */
  cursor: number;
  /** Indexes into `items`. */
  chosen: Set<number>;
}

export type PickKey =
  'up' | 'down' | 'space' | 'enter' | 'escape' | 'backspace' | 'all' | { char: string };

export type PickResult =
  | { done: false; state: PickState }
  | { done: true; indexes: number[] }
  | { done: true; cancelled: true };

export const PICK_ROWS = 10;

export function initPick(items: PickItem[], multi: boolean, initial = 0): PickState {
  return { items, multi, filter: '', cursor: Math.max(0, initial), chosen: new Set() };
}

/** Indexes into `items` that match the filter, in order. */
export function visible(state: PickState): number[] {
  const needle = state.filter.toLowerCase();
  return state.items
    .map((item, index) => ({ item, index }))
    .filter(({ item }) => !needle || item.label.toLowerCase().includes(needle))
    .map(({ index }) => index);
}

export function pickKey(state: PickState, key: PickKey): PickResult {
  const shown = visible(state);
  const at = Math.min(state.cursor, Math.max(0, shown.length - 1));
  const next = (patch: Partial<PickState>): PickResult => ({
    done: false,
    state: { ...state, ...patch },
  });
  if (key === 'escape') return { done: true, cancelled: true };
  if (key === 'up')
    return next({ cursor: shown.length ? (at - 1 + shown.length) % shown.length : 0 });
  if (key === 'down') return next({ cursor: shown.length ? (at + 1) % shown.length : 0 });
  if (key === 'backspace') return next({ filter: state.filter.slice(0, -1), cursor: 0 });
  if (key === 'space' && state.multi) {
    const index = shown[at];
    if (index === undefined) return next({});
    const chosen = new Set(state.chosen);
    if (chosen.has(index)) chosen.delete(index);
    else chosen.add(index);
    return next({ chosen });
  }
  if (key === 'all' && state.multi) {
    const everyShown = shown.every((i) => state.chosen.has(i));
    const chosen = new Set(state.chosen);
    for (const i of shown) {
      if (everyShown) chosen.delete(i);
      else chosen.add(i);
    }
    return next({ chosen });
  }
  if (key === 'enter') {
    if (state.multi) {
      // Enter with nothing ticked takes the highlighted one, as people expect.
      if (state.chosen.size)
        return { done: true, indexes: [...state.chosen].sort((a, b) => a - b) };
      const index = shown[at];
      return index === undefined ? next({}) : { done: true, indexes: [index] };
    }
    const index = shown[at];
    return index === undefined ? next({}) : { done: true, indexes: [index] };
  }
  if (typeof key === 'object' && key.char >= ' ') {
    return next({ filter: state.filter + key.char, cursor: 0 });
  }
  return next({});
}

/** The rows to draw: a window of the filtered list around the cursor. */
export function pickRows(state: PickState) {
  const shown = visible(state);
  const at = Math.min(state.cursor, Math.max(0, shown.length - 1));
  const start = Math.max(0, Math.min(at - Math.floor(PICK_ROWS / 2), shown.length - PICK_ROWS));
  const rows = shown.slice(start, start + PICK_ROWS).map((index, offset) => ({
    item: state.items[index]!,
    active: start + offset === at,
    chosen: state.chosen.has(index),
  }));
  return {
    rows,
    total: shown.length,
    above: start,
    below: Math.max(0, shown.length - start - PICK_ROWS),
  };
}

export function pickHelp(multi: boolean): string {
  return multi
    ? '↑↓ move · space select · ctrl+a all · type to filter · enter done · esc cancel'
    : '↑↓ move · type to filter · enter choose · esc cancel';
}

/** Maps raw terminal input to picker keys. */
export function parseTerminalKeys(chunk: string): Array<PickKey | 'interrupt'> {
  const keys: Array<PickKey | 'interrupt'> = [];
  let i = 0;
  while (i < chunk.length) {
    const rest = chunk.slice(i);
    if (rest.startsWith('\u001b[A') || rest.startsWith('\u001bOA')) {
      keys.push('up');
      i += 3;
    } else if (rest.startsWith('\u001b[B') || rest.startsWith('\u001bOB')) {
      keys.push('down');
      i += 3;
    } else if (rest.startsWith('\u001b[')) {
      // Other escape sequences (left, right, …) are ignored.
      i += 3;
    } else {
      const c = rest[0]!;
      i += 1;
      if (c === '\u001b') keys.push('escape');
      else if (c === '\u0003') keys.push('interrupt');
      else if (c === '\u0001') keys.push('all');
      else if (c === '\r' || c === '\n') keys.push('enter');
      else if (c === ' ') keys.push('space');
      else if (c === '\u007f' || c === '\b') keys.push('backspace');
      else if (c === '\u0010') keys.push('up');
      else if (c === '\u000e') keys.push('down');
      else if (c >= ' ') keys.push({ char: c });
    }
  }
  return keys;
}

// eslint-disable-next-line no-control-regex -- matches terminal colour codes on purpose
const ANSI = /\u001b\[[0-9;]*[A-Za-z]/g;

/**
 * Terminal rows the lines take up once long ones wrap. Redrawing moves the cursor up by
 * this many rows, so counting lines alone would leave the top of a wrapped picker behind.
 */
export function screenRows(lines: string[], columns: number | undefined): number {
  const width = columns && columns > 0 ? columns : 80;
  return lines.reduce(
    (rows, line) => rows + Math.max(1, Math.ceil([...line.replace(ANSI, '')].length / width)),
    0,
  );
}
