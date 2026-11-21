import { describe, expect, it } from 'vitest';
import { formatCsv, parseCsv, readCsvTable } from './csv';

describe('csv', () => {
  it('reads quotes, doubled quotes, commas and line breaks inside quotes', () => {
    const text = 'a,b,c\r\n"x, y","say ""hi""","line1\r\nline2"\r\nplain,,last\n';
    expect(parseCsv(text)).toEqual([
      ['a', 'b', 'c'],
      ['x, y', 'say "hi"', 'line1\r\nline2'],
      ['plain', '', 'last'],
    ]);
  });

  it('strips a byte order mark and skips blank lines, and keeps a last row without newline', () => {
    expect(parseCsv('\uFEFFname,value\n\nk,v')).toEqual([
      ['name', 'value'],
      ['k', 'v'],
    ]);
  });

  it('refuses an unterminated quoted value', () => {
    expect(() => parseCsv('a\n"open')).toThrow(/quoted/);
  });

  it('keys rows by a loose header name', () => {
    const table = readCsvTable(
      'Title,One-time password,URL\nGitHub,otpauth://x,https://github.com\n',
    );
    expect(table.rows).toEqual([
      { title: 'GitHub', onetimepassword: 'otpauth://x', url: 'https://github.com' },
    ]);
  });

  it('writes what it reads', () => {
    const rows = [
      ['label', 'notes'],
      ['a "quoted", value', 'multi\nline'],
      [' padded ', '=1+1'],
    ];
    expect(parseCsv(formatCsv(rows))).toEqual(rows);
  });
});
