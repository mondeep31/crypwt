import type { DecryptedSecret } from '../vault';
import { cleanTags, ImportError, loginItems, noteItem, splitTags, type ImportItem } from './common';
import { formatCsv, pick, readCsvTable } from './csv';

const LABEL = ['label', 'name', 'title'];

/**
 * Any CSV with a header row: label (or name, title), username, password, url, notes, tags,
 * and optionally type. It also reads back crypwt's own unencrypted CSV export.
 */
export function parseGenericCsv(text: string): ImportItem[] {
  const table = readCsvTable(text);
  const columns = new Set(Object.keys(table.rows[0] ?? {}));
  if (!LABEL.some((name) => columns.has(name)) && table.rows.length > 0) {
    throw new ImportError('the CSV file needs a "label", "name" or "title" column');
  }
  return table.rows.flatMap((row): ImportItem[] => {
    const label = pick(row, ...LABEL);
    const type = pick(row, 'type').trim().toLowerCase();
    const password = pick(row, 'password', 'pass', 'secret', 'key');
    const url = pick(row, 'url', 'website', 'uri', 'link');
    const notes = pick(row, 'notes', 'note', 'comments', 'extra');
    const tags = cleanTags(splitTags(pick(row, 'tags', 'tag', 'folder', 'group')));
    if (type === 'note' && !password) return [noteItem(label, notes, tags)];
    if ((type === 'totp' || type === 'api_key') && password) {
      const fields: Record<string, string> =
        type === 'totp' ? { seed: password.trim() } : { key: password, ...(url ? { url } : {}) };
      return [{ label, type, payload: { fields, notes: notes || undefined, tags } }];
    }
    return loginItems({
      label,
      username: pick(row, 'username', 'user', 'login', 'email'),
      password,
      url,
      totp: pick(row, 'totp', 'otp', 'otpauth'),
      notes,
      tags,
    });
  });
}

export const CSV_EXPORT_HEADER = ['label', 'type', 'username', 'password', 'url', 'notes', 'tags'];

/** The one value a type is about, put in the password column. */
const MAIN_FIELD: Record<string, string> = {
  login: 'password',
  api_key: 'key',
  totp: 'seed',
  ssh_key: 'private_key',
};

/**
 * A plain CSV of decrypted secrets, for other password managers. It holds every value in
 * the clear and drops what CSV cannot carry (attachments, field names of custom types).
 */
export function secretsToCsv(secrets: Pick<DecryptedSecret, 'label' | 'type' | 'payload'>[]) {
  const rows = secrets.map(({ label, type, payload }) => {
    const fields = { ...payload.fields };
    const main = MAIN_FIELD[type];
    const password = main ? (fields[main] ?? '') : '';
    if (main) delete fields[main];
    const username = fields.username ?? '';
    const url = fields.url ?? '';
    delete fields.username;
    delete fields.url;
    const content = type === 'note' ? (fields.content ?? '') : '';
    if (type === 'note') delete fields.content;
    const rest = Object.entries(fields).map(([key, value]) => `${key}: ${value}`);
    const notes = [content, ...rest, payload.notes ?? ''].filter(Boolean).join('\n');
    return [label, type, username, password, url, notes, (payload.tags ?? []).join('; ')];
  });
  return formatCsv([CSV_EXPORT_HEADER, ...rows]);
}
