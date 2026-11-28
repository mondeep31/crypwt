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
/** A built-in type id such as `login`, or `tpl:<template id>` for an org template. */
export const secretTypeSchema = z
  .string()
  .min(1)
  .max(44)
  .regex(/^(?:[a-z][a-z0-9_]*|tpl:[a-z0-9][a-z0-9-]{0,39})$/);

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
/** `crypwt login` without a password: the CLI's one-time public key, to receive the account key. */
export const cliLoginStartRequest = z.object({
  publicKey: key32Schema,
  deviceName: z.string().trim().min(1).max(64),
});
export const cliLoginPollRequest = z.object({
  code: z.string().trim().max(16),
  pollSecret: z.string().min(32).max(128),
});
/** The account key sealed to the CLI's public key, by a dashboard that has it unlocked. */
export const cliLoginApproveRequest = z.object({ sealedAccountKey: wrappedKeySchema });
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
/** Most secrets one link may carry. */
export const MAX_SHARE_ITEMS = 50;
/** SHA-256 of a passcode verifier, base64url: 32 bytes are 43 characters. */
export const shareVerifierSchema = z.string().regex(/^[A-Za-z0-9_-]{43}$/, 'not a verifier');
export const createShareRequest = z
  .object({
    id: idSchema,
    /** One secret (links without a passcode, as made before passcodes existed). */
    secretId: idSchema.optional(),
    /** The secrets a passcode-protected link carries something from. */
    secretIds: z.array(idSchema).min(1).max(MAX_SHARE_ITEMS).optional(),
    ciphertext: ciphertextSchema,
    expiresInHours: z.union(SHARE_EXPIRY_HOURS.map((h) => z.literal(h))),
    /** Present on passcode-protected links: the server checks openers against it. */
    verifierHash: shareVerifierSchema.optional(),
  })
  .refine((b) => (b.secretId ? 1 : 0) + (b.secretIds ? 1 : 0) === 1, {
    message: 'give either secretId or secretIds',
  })
  .refine((b) => !b.secretIds || b.verifierHash, {
    message: 'a link with several secrets needs a passcode',
  });
export const openShareRequest = z.object({ verifier: shareVerifierSchema.optional() });

export const createOrgRequest = z.object({ name: nameSchema });

// --- org security policy -----------------------------------------------------

export const AGENT_SHARE_MODES = ['allow', 'confirm', 'off'] as const;
export type AgentShareMode = (typeof AGENT_SHARE_MODES)[number];

export const domainSchema = z
  .string()
  .trim()
  .toLowerCase()
  .regex(/^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/, 'not a domain name');

const orgPolicyShape = {
  /** Members must have a two-factor code or a passkey to open anything in the org. */
  require2fa: z.boolean(),
  /** Empty means any address may be invited. Existing members are not affected. */
  allowedEmailDomains: z.array(domainSchema).max(50),
  /** Whether one-time share links may be created for secrets in the org. */
  shareLinks: z.boolean(),
  /** What happens when an agent shares a project through MCP. */
  agentShares: z.enum(AGENT_SHARE_MODES),
  /** Whether clients may check passwords against Have I Been Pwned (k-anonymity range API). */
  breachCheck: z.boolean(),
};
export const orgPolicySchema = z.object(orgPolicyShape);
export const orgPolicyPatchSchema = z.object(orgPolicyShape).partial();
export type OrgPolicy = z.infer<typeof orgPolicySchema>;
export type OrgPolicyPatch = z.infer<typeof orgPolicyPatchSchema>;
export const DEFAULT_ORG_POLICY: OrgPolicy = {
  require2fa: false,
  allowedEmailDomains: [],
  shareLinks: true,
  agentShares: 'allow',
  breachCheck: false,
};
/** Stored policies only hold what an owner changed; everything else is the default. */
export function resolvePolicy(stored: unknown): OrgPolicy {
  const parsed = orgPolicyPatchSchema.safeParse(stored ?? {});
  return { ...DEFAULT_ORG_POLICY, ...(parsed.success ? parsed.data : {}) };
}
/** Whether an email address may be invited under a policy. */
export function emailAllowed(policy: OrgPolicy, email: string): boolean {
  if (policy.allowedEmailDomains.length === 0) return true;
  const domain = email.slice(email.lastIndexOf('@') + 1).toLowerCase();
  return policy.allowedEmailDomains.includes(domain);
}

export const updateOrgRequest = z
  .object({ name: nameSchema.optional(), policy: orgPolicyPatchSchema.optional() })
  .refine((v) => v.name !== undefined || v.policy !== undefined, 'nothing to update');

// --- org secret templates ----------------------------------------------------

export const TEMPLATE_PREFIX = 'tpl:';
export const MAX_TEMPLATES = 50;
export const templateFieldSchema = z.object({
  key: z
    .string()
    .trim()
    .min(1)
    .max(60)
    .regex(/^[A-Za-z0-9_.-]+$/, 'letters, digits, _ . - only'),
  label: z.string().trim().min(1).max(80),
  sensitive: z.boolean(),
  multiline: z.boolean().optional(),
  required: z.boolean().optional(),
});
export const orgTemplateSchema = z
  .object({
    id: z.string().regex(/^[a-z0-9][a-z0-9-]{0,39}$/, 'lowercase letters, digits and -'),
    name: nameSchema,
    fields: z.array(templateFieldSchema).min(1).max(30),
  })
  .refine(
    (t) => new Set(t.fields.map((f) => f.key)).size === t.fields.length,
    'field keys must be unique',
  );
export type OrgTemplate = z.infer<typeof orgTemplateSchema>;
export const orgTemplatesRequest = z.object({
  templates: z
    .array(orgTemplateSchema)
    .max(MAX_TEMPLATES)
    .refine((ts) => new Set(ts.map((t) => t.id)).size === ts.length, 'template ids must be unique'),
});

// --- webhooks ------------------------------------------------------------------

/** Event groups a webhook can subscribe to; matched against the audit action prefix. */
export const WEBHOOK_EVENTS = [
  'secret',
  'attachment',
  'member',
  'project',
  'share',
  'org',
] as const;
export type WebhookEvent = (typeof WEBHOOK_EVENTS)[number];
export const createWebhookRequest = z.object({
  url: z.url({ protocol: /^https?$/ }).max(2000),
  events: z.array(z.enum(WEBHOOK_EVENTS)).min(1).max(WEBHOOK_EVENTS.length),
});
export type CreateWebhookRequest = z.infer<typeof createWebhookRequest>;
/** Switches a webhook off (queued deliveries are dropped) or back on. */
export const updateWebhookRequest = z.object({ enabled: z.boolean() });
export type UpdateWebhookRequest = z.infer<typeof updateWebhookRequest>;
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

// --- attachments ---------------------------------------------------------------

export const MAX_ATTACHMENT_BYTES = 5 * 1024 * 1024;
export const MAX_ATTACHMENTS_PER_SECRET = 20;
export const MAX_ATTACHMENT_BYTES_PER_PROJECT = 200 * 1024 * 1024;
/** Envelope of a 5 MiB file: base64url grows it by a third, plus nonce and tag. */
export const MAX_ATTACHMENT_CIPHERTEXT_LENGTH = 7_100_000;
export const addAttachmentRequest = z.object({
  id: idSchema,
  keyVersion: z.number().int().min(1),
  /** The attachment's own data key, wrapped under the project key. */
  wrappedKey: wrappedKeySchema,
  /** File name and type, encrypted under the data key. */
  meta: z.string().regex(ENVELOPE).max(4096),
  ciphertext: z.string().regex(ENVELOPE).max(MAX_ATTACHMENT_CIPHERTEXT_LENGTH),
  /** Plaintext size in bytes, for quotas and display. */
  size: z.number().int().min(0).max(MAX_ATTACHMENT_BYTES),
});
export type AddAttachmentRequest = z.infer<typeof addAttachmentRequest>;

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
  /** Attachments keep their bytes; only their data keys are re-wrapped. */
  attachments: z
    .array(z.object({ id: idSchema, wrappedKey: wrappedKeySchema }))
    .max(100_000)
    .default([]),
});

export type KdfParamsDto = z.infer<typeof kdfParamsSchema>;
export type RegisterRequest = z.input<typeof registerRequest>;
export type LoginRequest = z.input<typeof loginRequest>;
export type CliLoginStartRequest = z.input<typeof cliLoginStartRequest>;
export type CliLoginPollRequest = z.input<typeof cliLoginPollRequest>;
export type CliLoginApproveRequest = z.input<typeof cliLoginApproveRequest>;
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
export type RotateProjectRequest = z.input<typeof rotateProjectRequest>;
export type UpdateOrgRequest = z.input<typeof updateOrgRequest>;
export type CreateTokenRequest = z.infer<typeof createTokenRequest>;
export type PasskeyRegistrationJSON = z.input<typeof passkeyRegistrationSchema>;
export type PasskeyAssertionJSON = z.input<typeof passkeyAssertionSchema>;
export type AddPasskeyRequest = z.input<typeof addPasskeyRequest>;
export type CreateShareRequest = z.infer<typeof createShareRequest>;
export type OpenShareRequest = z.infer<typeof openShareRequest>;

/** Associated data for what a browser-approved CLI login seals to the CLI's key. */
export const CLI_LOGIN_CONTEXT = {
  token: 'crypwt:cli-login:token',
  accountKey: 'crypwt:cli-login:account-key',
} as const;
