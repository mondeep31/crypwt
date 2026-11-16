import { z } from 'zod';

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

/** Unknown type ids are treated as freeform, so new types need no server change. */
export function secretType(id: string): SecretTypeDef {
  return SECRET_TYPES.find((t) => t.id === id) ?? { ...CUSTOM, id, name: id };
}

/** The decrypted body of a secret. Only ever exists on a client. */
export const secretPayloadSchema = z.object({
  fields: z.record(z.string().min(1).max(200), z.string().max(1_000_000)),
  notes: z.string().max(10_000).optional(),
});
export type SecretPayload = z.infer<typeof secretPayloadSchema>;

export function validatePayload(typeId: string, payload: SecretPayload): string | null {
  const type = secretType(typeId);
  for (const field of type.fields) {
    if (field.required && !payload.fields[field.key]) return `${field.label} is required`;
  }
  if (!type.freeform) {
    const known = new Set(type.fields.map((f) => f.key));
    const extra = Object.keys(payload.fields).find((k) => !known.has(k));
    if (extra) return `unknown field "${extra}" for type ${type.id}`;
  }
  if (Object.keys(payload.fields).length === 0) return 'at least one field is required';
  return null;
}

export function isSensitive(typeId: string, fieldKey: string): boolean {
  const field = secretType(typeId).fields.find((f) => f.key === fieldKey);
  return field ? field.sensitive : true;
}
