import { describe, expect, it } from 'vitest';
import { formatDotenv, looksLikeDotenv, parseDotenv, parseDotenvLoose } from './dotenv';

describe('dotenv', () => {
  it('parses the usual forms', () => {
    const parsed = parseDotenv(
      [
        '# comment',
        'PLAIN=value',
        'export EXPORTED=1',
        'SPACED = padded value  # trailing',
        'EMPTY=',
        `SINGLE='lit$eral \\n'`,
        'DOUBLE="line1\\nline2 \\"q\\""',
        'MULTI="-----BEGIN',
        'body',
        '-----END"',
        'URL=postgres://u:p@h/db?x=1#frag',
      ].join('\n'),
    );
    expect(parsed).toEqual({
      PLAIN: 'value',
      EXPORTED: '1',
      SPACED: 'padded value',
      EMPTY: '',
      SINGLE: 'lit$eral \\n',
      DOUBLE: 'line1\nline2 "q"',
      MULTI: '-----BEGIN\nbody\n-----END',
      URL: 'postgres://u:p@h/db?x=1#frag',
    });
  });

  it('round-trips awkward values', () => {
    const values = {
      A: 'simple',
      B: 'has space',
      C: 'quo"te $x \\ back',
      D: 'multi\nline',
      E: '',
      F: "it's #1",
    };
    expect(parseDotenv(formatDotenv(values))).toEqual(values);
  });

  it('rejects malformed input', () => {
    expect(() => parseDotenv('NOEQUALS')).toThrow();
    expect(() => parseDotenv('1BAD=x')).toThrow();
    expect(() => parseDotenv('A="open')).toThrow();
  });
});

describe('parseDotenvLoose', () => {
  it('takes every pasted file at once, skipping lines that are not KEY=value', () => {
    const pasted = [
      '\uFEFF# .env.local',
      'export DB_URL=postgres://a',
      'API_KEY="multi',
      'line"',
      'this line is junk',
      '',
      '# .env.production',
      'DB_URL=postgres://b',
      'BROKEN="never closed',
      'TOKEN=abc # comment',
    ].join('\r\n');
    expect(parseDotenvLoose(pasted)).toEqual({
      values: {
        DB_URL: 'postgres://b',
        API_KEY: 'multi\nline',
        TOKEN: 'abc',
      },
      skipped: [5, 9],
    });
  });

  it('tells .env text from other pastes', () => {
    expect(looksLikeDotenv('hello world')).toBe(false);
    expect(looksLikeDotenv('  export FOO = bar')).toBe(true);
  });
});
