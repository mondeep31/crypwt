import {
  inspectPrivateKey,
  inspectPublicKey,
  normalizePrivateKey,
  type SshKeyInfo,
} from '@crypwt/crypto';
import { z } from 'zod';
import { TEMPLATE_PREFIX, type OrgTemplate } from './schemas';

export interface FieldDef {
  key: string;
  label: string;
  sensitive: boolean;
  multiline?: boolean;
  required?: boolean;
}

export interface SecretTypeDef {
  id: string;
  name: string;
  fields: FieldDef[];
  /** Accepts arbitrary extra fields beyond the listed ones. */
  freeform: boolean;
  /** Canonicalises field values before they are validated and encrypted. */
  normalize?: (fields: Record<string, string>) => Record<string, string>;
  /** Type-specific checks. Returns a problem to show the user, or null. */
  validate?: (fields: Record<string, string>) => string | null;
}

export const SECRET_TYPES: readonly SecretTypeDef[] = [
  {
    id: 'login',
    name: 'Login',
    freeform: false,
    fields: [
      { key: 'username', label: 'Username', sensitive: false },
      { key: 'password', label: 'Password', sensitive: true, required: true },
      { key: 'url', label: 'URL', sensitive: false },
    ],
  },
  { id: 'env', name: 'Environment', freeform: true, fields: [] },
  {
    id: 'ssh_key',
    name: 'SSH key',
    freeform: false,
    fields: [
      {
        key: 'private_key',
        label: 'Private key',
        sensitive: true,
        multiline: true,
        required: true,
      },
      { key: 'public_key', label: 'Public key', sensitive: false, multiline: true },
      { key: 'passphrase', label: 'Passphrase', sensitive: true },
    ],
    normalize: (fields) => ({
      ...fields,
      ...(fields.private_key ? { private_key: normalizePrivateKey(fields.private_key) } : {}),
      ...(fields.public_key ? { public_key: fields.public_key.trim() } : {}),
    }),
    validate: (fields) => {
      if (fields.private_key) {
        try {
          inspectPrivateKey(fields.private_key);
        } catch (error) {
          return `Private key: ${(error as Error).message}`;
        }
      }
      if (fields.public_key) {
        try {
          inspectPublicKey(fields.public_key);
        } catch (error) {
          return `Public key: ${(error as Error).message}`;
        }
      }
      return null;
    },
  },
  {
    id: 'totp',
    name: 'MFA code',
    freeform: false,
    fields: [{ key: 'seed', label: 'Secret or otpauth URI', sensitive: true, required: true }],
  },
  {
    id: 'api_key',
    name: 'API key',
    freeform: false,
    fields: [
      { key: 'key', label: 'Key', sensitive: true, required: true },
      { key: 'url', label: 'URL', sensitive: false },
    ],
  },
  {
    id: 'note',
    name: 'Note',
    freeform: false,
    fields: [
      { key: 'content', label: 'Content', sensitive: true, multiline: true, required: true },
    ],
  },
  { id: 'custom', name: 'Custom', freeform: true, fields: [] },
];

const CUSTOM = SECRET_TYPES.find((t) => t.id === 'custom')!;

/** The type id a secret made from an org template carries, e.g. `tpl:database`. */
export const templateTypeId = (templateId: string) => `${TEMPLATE_PREFIX}${templateId}`;

/** Turns an org template into a type with exactly the template's fields. */
export function templateType(template: OrgTemplate): SecretTypeDef {
  return {
    id: templateTypeId(template.id),
    name: template.name,
    freeform: false,
    fields: template.fields.map((f) => ({ ...f })),
  };
}

/**
 * Unknown type ids are treated as freeform, so new types need no server change. `tpl:<id>`
 * resolves against the org's templates; a template that was deleted (or not passed) falls
 * back to freeform too, so its secrets stay readable and editable.
 */
export function secretType(id: string, templates?: readonly OrgTemplate[]): SecretTypeDef {
  if (id.startsWith(TEMPLATE_PREFIX)) {
    const template = templates?.find((t) => templateTypeId(t.id) === id);
    if (template) return templateType(template);
  }
  return SECRET_TYPES.find((t) => t.id === id) ?? { ...CUSTOM, id, name: id };
}

/** The decrypted body of a secret. Only ever exists on a client. */
export const MAX_TAGS = 20;
export const tagSchema = z.string().trim().min(1).max(40);
export const secretPayloadSchema = z.object({
  fields: z.record(z.string().min(1).max(200), z.string().max(1_000_000)),
  notes: z.string().max(10_000).optional(),
  /** Encrypted with the rest of the payload, so the server never sees them. */
  tags: z.array(tagSchema).max(MAX_TAGS).optional(),
  /** Marks the secret stale this many days after its last change. */
  rotateAfterDays: z.number().int().min(1).max(3650).optional(),
});
export type SecretPayload = z.infer<typeof secretPayloadSchema>;

/** Trims tags, drops empty ones and removes case-insensitive duplicates, keeping the first spelling. */
export function normalizeTags(tags: readonly string[] | undefined): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of tags ?? []) {
    const tag = raw.trim();
    const key = tag.toLowerCase();
    if (!tag || seen.has(key)) continue;
    seen.add(key);
    out.push(tag);
  }
  return out;
}

/** Every tag used across the given secrets, sorted, without case-insensitive duplicates. */
export function allTags(secrets: readonly { payload: SecretPayload }[]): string[] {
  return normalizeTags(secrets.flatMap((s) => s.payload.tags ?? [])).sort((a, b) =>
    a.localeCompare(b, undefined, { sensitivity: 'base' }),
  );
}

/** True if the secret carries the tag, compared case-insensitively. */
export function hasTag(payload: SecretPayload, tag: string): boolean {
  const wanted = tag.trim().toLowerCase();
  return (payload.tags ?? []).some((t) => t.toLowerCase() === wanted);
}

/** Applies the type's canonical form (e.g. key line endings). Call before validating or saving. */
export function normalizePayload(
  typeId: string,
  payload: SecretPayload,
  templates?: readonly OrgTemplate[],
): SecretPayload {
  const type = secretType(typeId, templates);
  const { tags: rawTags, ...rest } = payload;
  const tags = normalizeTags(rawTags);
  const normalized: SecretPayload = { ...rest, ...(tags.length > 0 ? { tags } : {}) };
  return type.normalize ? { ...normalized, fields: type.normalize(normalized.fields) } : normalized;
}

export function validatePayload(
  typeId: string,
  payload: SecretPayload,
  templates?: readonly OrgTemplate[],
): string | null {
  const type = secretType(typeId, templates);
  for (const field of type.fields) {
    if (field.required && !payload.fields[field.key]) return `${field.label} is required`;
  }
  if (!type.freeform) {
    const known = new Set(type.fields.map((f) => f.key));
    const extra = Object.keys(payload.fields).find((k) => !known.has(k));
    if (extra) return `unknown field "${extra}" for type ${type.id}`;
  }
  if (Object.keys(payload.fields).length === 0) return 'at least one field is required';
  return type.validate?.(payload.fields) ?? null;
}

export interface SshKeySummary extends SshKeyInfo {
  /** Advice that does not block saving, e.g. an encrypted key with no passphrase stored. */
  warning: string | null;
}

/** Algorithm and fingerprint of a stored SSH key, for display. Null if it cannot be read. */
export function sshKeySummary(fields: Record<string, string>): SshKeySummary | null {
  if (!fields.private_key) return null;
  try {
    const info = inspectPrivateKey(fields.private_key);
    let fingerprint = info.fingerprint;
    if (!fingerprint && fields.public_key) {
      try {
        fingerprint = inspectPublicKey(fields.public_key).fingerprint;
      } catch {
        // Shown without a fingerprint; validation reports the bad public key on save.
      }
    }
    const warning =
      info.encrypted && !fields.passphrase
        ? 'This key is passphrase-protected but no passphrase is stored.'
        : null;
    return { ...info, fingerprint, warning };
  } catch {
    return null;
  }
}

export function isSensitive(
  typeId: string,
  fieldKey: string,
  templates?: readonly OrgTemplate[],
): boolean {
  const field = secretType(typeId, templates).fields.find((f) => f.key === fieldKey);
  return field ? field.sensitive : true;
}
