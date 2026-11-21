import { ImportError, loginItems, type ImportItem } from './common';
import { hasColumns, pick, readCsvTable } from './csv';

/**
 * A KeePassXC CSV export: "Group","Title","Username","Password","URL","Notes","TOTP",...
 * The group path becomes one tag, without the database's top-level "Root" group.
 */
export function parseKeePassXC(text: string): ImportItem[] {
  const table = readCsvTable(text);
  if (!hasColumns(table, 'group', 'title', 'password')) {
    throw new ImportError('not a KeePassXC CSV export (needs Group, Title and Password columns)');
  }
  return table.rows.flatMap((row) => {
    const parts = pick(row, 'group')
      .split('/')
      .map((part) => part.trim())
      .filter(Boolean);
    if (parts[0]?.toLowerCase() === 'root') parts.shift();
    return loginItems({
      label: pick(row, 'title'),
      username: pick(row, 'username'),
      password: pick(row, 'password'),
      url: pick(row, 'url'),
      totp: pick(row, 'totp'),
      notes: pick(row, 'notes'),
      tags: parts.length > 0 ? [parts.join('/')] : [],
    });
  });
}
