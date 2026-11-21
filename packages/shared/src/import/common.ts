import { MAX_TAGS, type SecretPayload } from '../secret-types';

export const IMPORT_FORMATS = [
  'bitwarden',
  '1password',
  'lastpass',
  'keepassxc',
  'csv',
  'crypwt',
] as const;
export type ImportFormat = (typeof IMPORT_FORMATS)[number];

export const IMPORT_FORMAT_NAMES: Record<ImportFormat, string> = {
  bitwarden: 'Bitwarden (JSON, unencrypted)',
  '1password': '1Password (CSV)',
  lastpass: 'LastPass (CSV)',
  keepassxc: 'KeePassXC (CSV)',
  csv: 'Generic CSV',
  crypwt: 'crypwt export (.cwtx)',
};

export interface ImportAttachment {
  name: string;
  type: string;
  bytes: Uint8Array;
}

/** One secret to create, already decrypted or parsed on this device. */
export interface ImportItem {
  label: string;
  type: string;
  payload: SecretPayload;
  attachments?: ImportAttachment[];
  /** The project it came from, for crypwt exports that hold several. */
  project?: string;
}

export const MAX_LABEL_LENGTH = 120;
const MAX_TAG_LENGTH = 40;

export class ImportError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ImportError';
  }
}

const clean = (value: string | undefined | null) => (value ?? '').trim();

/** Tags that satisfy the payload schema: trimmed, at most 40 characters, at most 20, no repeats. */
export function cleanTags(tags: (string | undefined | null)[]): string[] | undefined {
  const out: string[] = [];
  for (const raw of tags) {
    const tag = clean(raw).slice(0, MAX_TAG_LENGTH).trim();
    if (tag && !out.includes(tag)) out.push(tag);
    if (out.length === MAX_TAGS) break;
  }
  return out.length > 0 ? out : undefined;
}

/** Splits a "a, b; c" tag cell. */
export function splitTags(cell: string): string[] {
  return cell.split(/[,;]/);
}

function payload(
  fields: Record<string, string>,
  notes: string,
  tags: string[] | undefined,
): SecretPayload {
  return {
    fields,
    ...(notes ? { notes } : {}),
    ...(tags ? { tags } : {}),
  };
}

export interface LoginInput {
  label: string;
  username?: string;
  password?: string;
  url?: string;
  totp?: string;
  notes?: string;
  tags?: string[];
  /** Fields the login type has no place for; they go into a custom secret. */
  extra?: Record<string, string>;
}

/**
 * A login as most managers store it. Without a password it is not a valid login here, so it
 * becomes a custom secret (or a note if only text is left). A TOTP seed becomes its own
 * `<label> (TOTP)` secret, as MFA codes are a separate type.
 */
export function loginItems(input: LoginInput): ImportItem[] {
  const tags = cleanTags(input.tags ?? []);
  const notes = clean(input.notes) ? (input.notes ?? '') : '';
  const fields: Record<string, string> = {};
  if (clean(input.username)) fields.username = clean(input.username);
  if (input.password) fields.password = input.password;
  if (clean(input.url)) fields.url = clean(input.url);
  const extra = Object.entries(input.extra ?? {}).filter(([k, v]) => clean(k) && v !== '');

  const items: ImportItem[] = [];
  if (fields.password && extra.length === 0) {
    items.push({ label: input.label, type: 'login', payload: payload(fields, notes, tags) });
  } else if (Object.keys(fields).length > 0 || extra.length > 0) {
    for (const [key, value] of extra) fields[uniqueKey(fields, clean(key))] = value;
    items.push({ label: input.label, type: 'custom', payload: payload(fields, notes, tags) });
  } else if (notes || !clean(input.totp)) {
    items.push(noteItem(input.label, notes, input.tags));
  }
  if (clean(input.totp)) {
    items.push({
      label: items.length > 0 ? `${input.label} (TOTP)` : input.label,
      type: 'totp',
      payload: payload({ seed: clean(input.totp) }, '', tags),
    });
  }
  return items;
}

export function noteItem(label: string, content: string, tags?: string[]): ImportItem {
  return {
    label,
    type: 'note',
    payload: payload(content.trim() ? { content } : {}, '', cleanTags(tags ?? [])),
  };
}

/** Custom fields keyed by name, renaming repeats ("field", "field 2"). */
export function uniqueKey(fields: Record<string, string>, key: string): string {
  const base = key.slice(0, 190) || 'field';
  if (!(base in fields)) return base;
  let n = 2;
  while (`${base} ${n}` in fields) n += 1;
  return `${base} ${n}`;
}

function cleanLabel(label: string): string {
  // Control characters are refused by the server; newlines and tabs become spaces.
  // eslint-disable-next-line no-control-regex
  const flat = label.replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ');
  return flat.trim().slice(0, MAX_LABEL_LENGTH).trim() || 'Untitled';
}

/**
 * Makes labels fit: trimmed, at most 120 characters, and distinct from each other and from
 * `existing` by appending " (2)", " (3)", ... Tags are cleaned to fit the schema too.
 */
export function prepareItems(items: ImportItem[], existing: Iterable<string> = []): ImportItem[] {
  const taken = new Set(existing);
  return items.map((item) => {
    const base = cleanLabel(item.label);
    let label = base;
    for (let n = 2; taken.has(label); n += 1) {
      const suffix = ` (${n})`;
      label = `${base.slice(0, MAX_LABEL_LENGTH - suffix.length).trimEnd()}${suffix}`;
    }
    taken.add(label);
    const tags = cleanTags(item.payload.tags ?? []);
    const { tags: _tags, ...rest } = item.payload;
    return { ...item, label, payload: tags ? { ...rest, tags } : rest };
  });
}
