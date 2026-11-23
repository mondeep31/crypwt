import { describe, expect, it } from 'vitest';
import { createProgram } from '../program';
import { commandTree, complete, type Value, type ValueKind } from './complete';
import { quote, tokenize } from './tokenize';

const commands = commandTree(createProgram());
const none = () => undefined;
const labels = (input: string, values: (k: ValueKind, p?: string) => Value[] | undefined = none) =>
  complete(input, commands, values).suggestions.map((s) => s.label);

describe('tokenize', () => {
  it('splits like a shell, keeping quoted words and escapes together', () => {
    expect(tokenize(`secret set "db root" -f 'pass word=a b' x\\ y`)).toEqual([
      'secret',
      'set',
      'db root',
      '-f',
      'pass word=a b',
      'x y',
    ]);
    expect(tokenize('  ')).toEqual([]);
    expect(tokenize('a ""')).toEqual(['a', '']);
    expect(tokenize('get "half open')).toEqual(['get', 'half open']);
  });

  it('quotes only words that need it, and round-trips', () => {
    expect(quote('plain')).toBe('plain');
    for (const word of ['two words', 'say "hi"', 'back\\slash', '']) {
      expect(tokenize(quote(word))).toEqual([word]);
    }
  });
});

describe('complete', () => {
  it('suggests nothing without a leading slash', () => {
    expect(labels('secret')).toEqual([]);
  });

  it('lists every runnable command for a bare slash, without `run`-style groups', () => {
    const all = labels('/');
    expect(all).toContain('/secret get');
    expect(all).toContain('/org webhook rotate');
    expect(all).toContain('/login');
    // Pure groups only hold subcommands.
    expect(all).not.toContain('/secret');
    expect(all).not.toContain('/org webhook');
  });

  it('filters by prefix, then by any word, so /get finds secret get', () => {
    expect(labels('/sec').slice(0, 3)).toEqual(['/secret types', '/secret list', '/secret star']);
    expect(labels('/secret g')).toEqual(['/secret get', '/secret generate']);
    expect(labels('/get')).toEqual(expect.arrayContaining(['/secret get', '/ssh get']));
    expect(labels('/nothing-like-this')).toEqual([]);
  });

  it('completes into a group and inserts the full path', () => {
    const { suggestions } = complete('/org webhook ', commands, none);
    expect(suggestions.map((s) => s.label)).toEqual([
      '/org webhook list',
      '/org webhook add',
      '/org webhook rm',
      '/org webhook disable',
      '/org webhook enable',
      '/org webhook rotate',
      '/org webhook test',
    ]);
    expect(suggestions[0]!.insert).toBe('/org webhook list ');
  });

  it('offers options of the command after a dash', () => {
    const { suggestions } = complete('/secret get db -', commands, none);
    expect(suggestions.map((s) => s.insert)).toEqual(
      expect.arrayContaining([
        '/secret get db --field ',
        '/secret get db --json ',
        '/secret get db --project ',
      ]),
    );
  });

  it('asks for secret labels in the label position, then offers them quoted', () => {
    expect(complete('/secret get ', commands, none)).toMatchObject({
      suggestions: [],
      hint: '/secret get <label> [options]',
      wants: { kind: 'secret' },
    });
    const values = (kind: ValueKind) =>
      kind === 'secret'
        ? [{ value: 'db-root' }, { value: 'deploy key' }, { value: 'api' }]
        : undefined;
    const { suggestions } = complete('/secret get d', commands, values);
    expect(suggestions.map((s) => s.insert)).toEqual([
      '/secret get db-root ',
      '/secret get "deploy key" ',
    ]);
  });

  it('reads -p so labels come from that project', () => {
    expect(complete('/secret get -p backend ', commands, none).wants).toEqual({
      kind: 'secret',
      project: 'backend',
    });
    expect(complete('/secret get -p ', commands, none).wants).toEqual({ kind: 'project' });
  });

  it('knows project, org and webhook arguments, and nothing for free text', () => {
    expect(complete('/project use ', commands, none).wants?.kind).toBe('project');
    expect(complete('/org use ', commands, none).wants?.kind).toBe('org');
    expect(complete('/org webhook rotate ', commands, none).wants?.kind).toBe('webhook');
    expect(complete('/org rename ', commands, none).wants).toBeUndefined();
    expect(complete('/secret set db ', commands, none)).toMatchObject({
      suggestions: [],
      hint: '/secret set <label> [options]',
    });
  });

  it('accepts aliases on the way down', () => {
    expect(complete('/org webhook ls ', commands, none).hint).toBe('/org webhook list');
  });
});
