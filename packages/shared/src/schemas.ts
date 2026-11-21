import { z } from 'zod';

const BASE64URL = /^[A-Za-z0-9_-]+$/;
const ENVELOPE = /^v1\.[A-Za-z0-9_-]+$/;

/** 1 MiB of ciphertext is far beyond any password, key file or .env. */
export const MAX_CIPHERTEXT_LENGTH = 1_400_000;

/** Enforced by clients; the server never sees the password. */
export const MIN_PASSWORD_LENGTH = 12;

export const emailSchema = z.string().trim().toLowerCase().max(254).pipe(z.email());
export const idSchema = z.uuid();
export const key32Schema = z.string().regex(BASE64URL).length(43);
export const saltSchema = z.string().regex(BASE64URL).min(22).max(64);
export const wrappedKeySchema = z.string().regex(ENVELOPE).max(512);
export const ciphertextSchema = z.string().regex(ENVELOPE).max(MAX_CIPHERTEXT_LENGTH);
export const totpCodeSchema = z.string().regex(/^\d{6}$/);

export const kdfParamsSchema = z.object({
  algorithm: z.literal('argon2id'),
  memoryKiB: z
    .number()
    .int()
    .min(19 * 1024)
    .max(1024 * 1024),
  iterations: z.number().int().min(2).max(20),
  parallelism: z.number().int().min(1).max(8),
});

export const ROLES = ['owner', 'editor', 'viewer'] as const;
export const roleSchema = z.enum(ROLES);
export type Role = z.infer<typeof roleSchema>;

export const ASSIGNABLE_ROLES = ROLES;
export const assignableRoleSchema = roleSchema;
export type AssignableRole = Role;

export const ORG_ROLES = ['owner', 'member'] as const;
export const orgRoleSchema = z.enum(ORG_ROLES);
export type OrgRole = z.infer<typeof orgRoleSchema>;

const ROLE_RANK: Record<Role, number> = { viewer: 0, editor: 1, owner: 2 };
export function roleAtLeast(role: Role | null | undefined, minimum: Role): boolean {
  return !!role && ROLE_RANK[role] >= ROLE_RANK[minimum];
}

/**
 * Who may manage a project's membership: its owners, and the owners of the
 * organization it belongs to. Editors and viewers manage nobody.
 */
export function canManageProject(projectRole: Role | null | undefined, orgRole?: OrgRole | null) {
  return projectRole === 'owner' || orgRole === 'owner';
}
const nameSchema = z.string().trim().min(1).max(80);
export const labelSchema = z
  .string()
  .trim()
  .min(1)
  .max(120)
  .regex(/^[^\p{Cc}]+$/u, 'control characters are not allowed');
export const secretTypeSchema = z
  .string()
  .min(1)
  .max(40)
  .regex(/^[a-z][a-z0-9_]*$/);

const passwordEnrollment = {
  authKey: key32Schema,
  kdfSalt: saltSchema,
  kdfParams: kdfParamsSchema,
  wrappedAccountKey: wrappedKeySchema,
};
const recoveryEnrollment = {
  recoveryAuthKey: key32Schema,
  recoveryWrappedAccountKey: wrappedKeySchema,
};

export const preloginRequest = z.object({ email: emailSchema });
export const registerRequest = z.object({
  email: emailSchema,
  ...passwordEnrollment,
  ...recoveryEnrollment,
  publicKey: key32Schema,
  wrappedPrivateKey: wrappedKeySchema,
  inviteToken: z.string().max(128).optional(),
  client: z.enum(['web', 'cli']).default('web'),
});
export const loginRequest = z.object({
  email: emailSchema,
  authKey: key32Schema,
  totpCode: z.string().trim().max(32).optional(),
  client: z.enum(['web', 'cli']).default('web'),
});
export const changePasswordRequest = z.object({
  currentAuthKey: key32Schema,
  ...passwordEnrollment,
});
export const recoverStartRequest = z.object({ email: emailSchema, recoveryAuthKey: key32Schema });
export const recoverCompleteRequest = z.object({
  recoveryToken: z.string().min(20).max(128),
  ...passwordEnrollment,
  ...recoveryEnrollment,
});
export const rotateRecoveryKeyRequest = z.object({ authKey: key32Schema, ...recoveryEnrollment });
export const updateAccountRequest = z.object({ confirmAgentShares: z.boolean() });
export const totpEnableRequest = z.object({ code: totpCodeSchema });
export const totpDisableRequest = z.object({
  authKey: key32Schema,
  code: z.string().trim().max(32),
});
export const createTokenRequest = z.object({
  name: nameSchema,
  expiresInDays: z.number().int().min(1).max(365).optional(),
});

const base64UrlSchema = z.string().regex(BASE64URL).max(16_384);

/** A browser's answer to `navigator.credentials.create()`, as WebAuthn's JSON encoding. */
export const passkeyRegistrationSchema = z.object({
  id: base64UrlSchema,
  rawId: base64UrlSchema,
  type: z.literal('public-key'),
  response: z.object({
    clientDataJSON: base64UrlSchema,
    attestationObject: base64UrlSchema,
    transports: z.array(z.string().max(32)).max(10).optional(),
  }),
  authenticatorAttachment: z.enum(['platform', 'cross-platform']).optional(),
  clientExtensionResults: z.record(z.string(), z.unknown()).default({}),
});

/** A browser's answer to `navigator.credentials.get()`. */
export const passkeyAssertionSchema = z.object({
  id: base64UrlSchema,
  rawId: base64UrlSchema,
  type: z.literal('public-key'),
  response: z.object({
    clientDataJSON: base64UrlSchema,
    authenticatorData: base64UrlSchema,
    signature: base64UrlSchema,
    userHandle: base64UrlSchema.optional(),
  }),
  authenticatorAttachment: z.enum(['platform', 'cross-platform']).optional(),
  clientExtensionResults: z.record(z.string(), z.unknown()).default({}),
});

export const addPasskeyRequest = z.object({
  challengeId: idSchema,
  /** Adding a way to log in is sensitive, so the master password is checked again. */
  authKey: key32Schema,
  name: nameSchema,
  credential: passkeyRegistrationSchema,
  wrappedAccountKey: wrappedKeySchema,
});
export const passkeyAssertionRequest = z.object({
  challengeId: idSchema,
  credential: passkeyAssertionSchema,
});
export const passkeyLoginRequest = passkeyAssertionRequest.extend({
  client: z.literal('web').default('web'),
});

/** How long a one-time link stays openable: an hour, a day or a week. */
export const SHARE_EXPIRY_HOURS = [1, 24, 168] as const;
export const createShareRequest = z.object({
  id: idSchema,
  secretId: idSchema,
  ciphertext: ciphertextSchema,
  expiresInHours: z.union(SHARE_EXPIRY_HOURS.map((h) => z.literal(h))),
});

export const createOrgRequest = z.object({ name: nameSchema });
export const updateOrgRequest = z.object({ name: nameSchema });
export const orgMemberRequest = z.object({ email: emailSchema, role: orgRoleSchema });
export const updateOrgMemberRequest = z.object({ role: orgRoleSchema });

/** Query string of an org's audit log. Values arrive as strings. */
export const auditQuerySchema = z
  .object({
    projectId: idSchema.optional(),
    projectName: z.string().min(1).max(80).optional(),
    actorId: idSchema.optional(),
    before: idSchema.optional(),
    limit: z.coerce.number().int().min(1).max(200).optional(),
  })
  .refine((q) => !(q.projectId && q.projectName), 'pass projectId or projectName, not both');

export const createProjectRequest = z.object({
  id: idSchema,
  orgId: idSchema,
  name: nameSchema,
  description: z.string().trim().max(280).default(''),
  wrappedProjectKey: wrappedKeySchema,
});
export const updateProjectRequest = z
  .object({ name: nameSchema, description: z.string().trim().max(280) })
  .partial()
  .refine((v) => Object.keys(v).length > 0, 'nothing to update');

export const shareRequest = z.object({ email: emailSchema, role: assignableRoleSchema });
export const updateMemberRequest = z.object({ role: assignableRoleSchema });
export const fulfilKeyRequest = z.object({
  wrappedProjectKey: wrappedKeySchema,
  keyVersion: z.number().int().min(1),
});
export const instanceInviteRequest = z.object({ email: emailSchema });
/** Deleting your own account is checked against the master password. */
export const deleteAccountRequest = z.object({ authKey: key32Schema });
export type DeleteAccountRequest = z.infer<typeof deleteAccountRequest>;

export const createSecretRequest = z.object({
  id: idSchema,
  label: labelSchema,
  type: secretTypeSchema,
  ciphertext: ciphertextSchema,
  keyVersion: z.number().int().min(1),
});
export const updateSecretRequest = z
  .object({
    label: labelSchema.optional(),
    type: secretTypeSchema.optional(),
    value: z
      .object({
        ciphertext: ciphertextSchema,
        version: z.number().int().min(2),
        keyVersion: z.number().int().min(1),
      })
      .optional(),
  })
  .refine(
    (v) => v.label !== undefined || v.type !== undefined || v.value !== undefined,
    'nothing to update',
  );

export const rotateProjectRequest = z.object({
  keyVersion: z.number().int().min(2),
  members: z.array(z.object({ userId: idSchema, wrappedProjectKey: wrappedKeySchema })).max(10_000),
  secrets: z
    .array(
      z.object({
        secretId: idSchema,
        version: z.number().int().min(1),
        ciphertext: ciphertextSchema,
      }),
    )
    .max(100_000),
});

export type KdfParamsDto = z.infer<typeof kdfParamsSchema>;
export type RegisterRequest = z.input<typeof registerRequest>;
export type LoginRequest = z.input<typeof loginRequest>;
export type ChangePasswordRequest = z.infer<typeof changePasswordRequest>;
export type RecoverCompleteRequest = z.infer<typeof recoverCompleteRequest>;
export type RotateRecoveryKeyRequest = z.infer<typeof rotateRecoveryKeyRequest>;
export type CreateOrgRequest = z.infer<typeof createOrgRequest>;
export type OrgMemberRequest = z.infer<typeof orgMemberRequest>;
export type CreateProjectRequest = z.input<typeof createProjectRequest>;
export type UpdateProjectRequest = z.infer<typeof updateProjectRequest>;
export type ShareRequest = z.infer<typeof shareRequest>;
export type CreateSecretRequest = z.infer<typeof createSecretRequest>;
export type UpdateSecretRequest = z.infer<typeof updateSecretRequest>;
export type RotateProjectRequest = z.infer<typeof rotateProjectRequest>;
export type CreateTokenRequest = z.infer<typeof createTokenRequest>;
export type PasskeyRegistrationJSON = z.input<typeof passkeyRegistrationSchema>;
export type PasskeyAssertionJSON = z.input<typeof passkeyAssertionSchema>;
export type AddPasskeyRequest = z.input<typeof addPasskeyRequest>;
export type CreateShareRequest = z.infer<typeof createShareRequest>;
