import { describe, expect, it } from 'vitest';
import { formatDotenv, parseDotenv } from './dotenv';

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
