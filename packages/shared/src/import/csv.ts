/**
 * A small RFC 4180 reader and writer: quoted fields, doubled quotes, commas and line
 * breaks inside quotes, CRLF or LF row ends, and a leading byte order mark.
 */

export function parseCsv(text: string): string[][] {
  const input = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let quoted = false;
  let i = 0;

  const endField = () => {
    row.push(field);
    field = '';
  };
  const endRow = () => {
    endField();
    // A blank line is not a record.
    if (row.length > 1 || row[0] !== '') rows.push(row);
    row = [];
  };

  while (i < input.length) {
    const char = input[i]!;
    if (quoted) {
      if (char === '"') {
        if (input[i + 1] === '"') {
          field += '"';
          i += 2;
          continue;
        }
        quoted = false;
      } else {
        field += char;
      }
      i += 1;
      continue;
    }
    if (char === '"' && field === '') quoted = true;
    else if (char === ',') endField();
    else if (char === '\r' && input[i + 1] === '\n') {
      endRow();
      i += 1;
    } else if (char === '\n' || char === '\r') endRow();
    else field += char;
    i += 1;
  }
  if (quoted) throw new Error('the CSV file ends inside a quoted value');
  if (field !== '' || row.length > 0) endRow();
  return rows;
}

/** Header names compared without case, spaces or punctuation: "One-time password" → "onetimepassword". */
export function headerKey(name: string): string {
  return name.toLowerCase().replace(/[^a-z0-9]/g, '');
}

export interface CsvTable {
  header: string[];
  /** Each row keyed by `headerKey` of its column name. */
  rows: Record<string, string>[];
}

export function readCsvTable(text: string): CsvTable {
  const [header, ...body] = parseCsv(text);
  if (!header) throw new Error('the CSV file is empty');
  const keys = header.map(headerKey);
  const rows = body.map((cells) => {
    const record: Record<string, string> = {};
    keys.forEach((key, column) => {
      if (key && record[key] === undefined) record[key] = cells[column] ?? '';
    });
    return record;
  });
  return { header, rows };
}

/** First non-empty value among several possible column names. */
export function pick(row: Record<string, string>, ...names: string[]): string {
  for (const name of names) {
    const value = row[headerKey(name)];
    if (value !== undefined && value.trim() !== '') return value;
  }
  return '';
}

export function hasColumns(table: CsvTable, ...names: string[]): boolean {
  const present = new Set(table.header.map(headerKey));
  return names.every((name) => present.has(headerKey(name)));
}

function escapeCell(value: string): string {
  return /[",\r\n]/.test(value) || /^\s|\s$/.test(value) ? `"${value.replace(/"/g, '""')}"` : value;
}

export function formatCsv(rows: string[][]): string {
  return rows.map((row) => row.map(escapeCell).join(',')).join('\r\n') + '\r\n';
}
