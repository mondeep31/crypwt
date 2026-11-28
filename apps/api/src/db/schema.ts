import {
  bigint,
  boolean,
  index,
  integer,
  jsonb,
  pgTable,
  primaryKey,
  text,
  timestamp,
  uniqueIndex,
  uuid,
} from 'drizzle-orm/pg-core';
import { sql } from 'drizzle-orm';
import type {
  GrantChannel,
  KdfParamsDto,
  MemberStatus,
  OrgPolicyPatch,
  OrgRole,
  OrgTemplate,
  Role,
  WebhookEvent,
} from '@crypwt/shared';

const createdAt = () => timestamp('created_at', { withTimezone: true }).notNull().defaultNow();

export const users = pgTable('users', {
  id: uuid('id').primaryKey().defaultRandom(),
  email: text('email').notNull().unique(),
  /** Argon2id of the client-derived auth key. The master password never reaches the server. */
  authHash: text('auth_hash').notNull(),
  kdfSalt: text('kdf_salt').notNull(),
  kdfParams: jsonb('kdf_params').$type<KdfParamsDto>().notNull(),
  wrappedAccountKey: text('wrapped_account_key').notNull(),
  recoveryAuthHash: text('recovery_auth_hash').notNull(),
  recoveryWrappedAccountKey: text('recovery_wrapped_account_key').notNull(),
  publicKey: text('public_key').notNull(),
  wrappedPrivateKey: text('wrapped_private_key').notNull(),
  isAdmin: boolean('is_admin').notNull().default(false),
  totpSecretEnc: text('totp_secret_enc'),
  totpEnabled: boolean('totp_enabled').notNull().default(false),
  totpLastCounter: bigint('totp_last_counter', { mode: 'number' }).notNull().default(0),
  confirmAgentShares: boolean('confirm_agent_shares').notNull().default(false),
  failedLogins: integer('failed_logins').notNull().default(0),
  lockedUntil: timestamp('locked_until', { withTimezone: true }),
  /** Set by an instance admin. A disabled account cannot sign in or use its tokens. */
  disabledAt: timestamp('disabled_at', { withTimezone: true }),
  createdAt: createdAt(),
});

export const recoveryCodes = pgTable(
  'recovery_codes',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    codeHash: text('code_hash').notNull(),
    usedAt: timestamp('used_at', { withTimezone: true }),
  },
  (t) => [index('recovery_codes_user_idx').on(t.userId)],
);

export const sessions = pgTable(
  'sessions',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    /** SHA-256 of the bearer token. The token itself is never stored. */
    tokenHash: text('token_hash').notNull().unique(),
    kind: text('kind').$type<'web' | 'cli' | 'recovery'>().notNull(),
    ip: text('ip'),
    userAgent: text('user_agent'),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
    lastUsedAt: timestamp('last_used_at', { withTimezone: true }).notNull().defaultNow(),
    createdAt: createdAt(),
  },
  (t) => [index('sessions_user_idx').on(t.userId)],
);

export const apiTokens = pgTable(
  'api_tokens',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    name: text('name').notNull(),
    tokenHash: text('token_hash').notNull().unique(),
    scopes: jsonb('scopes').$type<string[]>().notNull(),
    expiresAt: timestamp('expires_at', { withTimezone: true }),
    lastUsedAt: timestamp('last_used_at', { withTimezone: true }),
    createdAt: createdAt(),
  },
  (t) => [index('api_tokens_user_idx').on(t.userId)],
);

/**
 * A WebAuthn passkey. It signs logins, and its PRF output (which only the authenticator
 * can produce) wraps a copy of the account key, so it can unlock the vault on its own.
 */
export const passkeys = pgTable(
  'passkeys',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    /** base64url credential id, as the authenticator reports it. */
    credentialId: text('credential_id').notNull().unique(),
    /** base64url COSE public key. */
    publicKey: text('public_key').notNull(),
    signCount: bigint('sign_count', { mode: 'number' }).notNull().default(0),
    transports: jsonb('transports').$type<string[]>().notNull().default([]),
    /** Whether the authenticator syncs it (e.g. iCloud Keychain). */
    backedUp: boolean('backed_up').notNull().default(false),
    name: text('name').notNull(),
    /** Account key wrapped under a key derived from this passkey's PRF output. */
    wrappedAccountKey: text('wrapped_account_key').notNull(),
    lastUsedAt: timestamp('last_used_at', { withTimezone: true }),
    createdAt: createdAt(),
  },
  (t) => [index('passkeys_user_idx').on(t.userId)],
);

/** Single-use WebAuthn challenges; taken (deleted) when a response is checked. */
export const authChallenges = pgTable(
  'auth_challenges',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    /** Null for a discoverable login, where the user is not known until the passkey answers. */
    userId: uuid('user_id').references(() => users.id, { onDelete: 'cascade' }),
    purpose: text('purpose').$type<'register' | 'login' | 'unlock'>().notNull(),
    challenge: text('challenge').notNull(),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
  },
  (t) => [index('auth_challenges_expires_idx').on(t.expiresAt)],
);

export const organizations = pgTable(
  'organizations',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    name: text('name').notNull(),
    createdBy: uuid('created_by').references(() => users.id, { onDelete: 'set null' }),
    /** Only the settings an owner changed; see `resolvePolicy`. */
    policy: jsonb('policy').$type<OrgPolicyPatch>().notNull().default({}),
    /** A personal vault: one owner, never shared. */
    personal: boolean('personal').notNull().default(false),
    /** Org-defined secret types. Names are visible to the server, like labels. */
    templates: jsonb('templates').$type<OrgTemplate[]>().notNull().default([]),
    createdAt: createdAt(),
  },
  (t) => [
    uniqueIndex('organizations_personal_owner_idx')
      .on(t.createdBy)
      .where(sql`${t.personal}`),
  ],
);

/**
 * Org owners manage every project in the org but hold no project key unless they
 * are also a project member. Members are listed for sharing and housekeeping.
 */
export const orgMembers = pgTable(
  'org_members',
  {
    orgId: uuid('org_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'cascade' }),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    role: text('role').$type<OrgRole>().notNull(),
    createdAt: createdAt(),
  },
  (t) => [primaryKey({ columns: [t.orgId, t.userId] }), index('org_members_user_idx').on(t.userId)],
);

export const projects = pgTable(
  'projects',
  {
    /** Chosen by the creating client so it can be bound into the wrapped project key. */
    id: uuid('id').primaryKey(),
    /** No cascade: an org can only be deleted once it has no projects left. */
    orgId: uuid('org_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'restrict' }),
    name: text('name').notNull(),
    description: text('description').notNull().default(''),
    keyVersion: integer('key_version').notNull().default(1),
    needsRotation: boolean('needs_rotation').notNull().default(false),
    createdBy: uuid('created_by').references(() => users.id, { onDelete: 'set null' }),
    createdAt: createdAt(),
  },
  (t) => [index('projects_org_idx').on(t.orgId)],
);

export const projectMembers = pgTable(
  'project_members',
  {
    projectId: uuid('project_id')
      .notNull()
      .references(() => projects.id, { onDelete: 'cascade' }),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    role: text('role').$type<Role>().notNull(),
    status: text('status').$type<MemberStatus>().notNull(),
    /** Project key sealed to this member's public key. Null while `pending_key`. */
    wrappedProjectKey: text('wrapped_project_key'),
    grantedBy: uuid('granted_by').references(() => users.id, { onDelete: 'set null' }),
    grantedVia: text('granted_via').$type<GrantChannel>().notNull(),
    createdAt: createdAt(),
  },
  (t) => [
    primaryKey({ columns: [t.projectId, t.userId] }),
    index('project_members_user_idx').on(t.userId),
  ],
);

export const invites = pgTable(
  'invites',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    /** Null for an instance-level invite that only permits registration. */
    projectId: uuid('project_id').references(() => projects.id, { onDelete: 'cascade' }),
    /** Set for an invite into an organization; `orgRole` is then the role granted there. */
    orgId: uuid('org_id').references(() => organizations.id, { onDelete: 'cascade' }),
    orgRole: text('org_role').$type<OrgRole>(),
    email: text('email').notNull(),
    role: text('role').$type<Role>().notNull(),
    tokenHash: text('token_hash').notNull().unique(),
    invitedBy: uuid('invited_by').references(() => users.id, { onDelete: 'set null' }),
    via: text('via').$type<GrantChannel>().notNull(),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
    createdAt: createdAt(),
  },
  (t) => [
    index('invites_email_idx').on(t.email),
    index('invites_project_idx').on(t.projectId),
    index('invites_org_idx').on(t.orgId),
  ],
);

export const secrets = pgTable(
  'secrets',
  {
    id: uuid('id').primaryKey(),
    projectId: uuid('project_id')
      .notNull()
      .references(() => projects.id, { onDelete: 'cascade' }),
    label: text('label').notNull(),
    type: text('type').notNull(),
    currentVersion: integer('current_version').notNull().default(1),
    createdBy: uuid('created_by').references(() => users.id, { onDelete: 'set null' }),
    createdAt: createdAt(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [uniqueIndex('secrets_project_label_idx').on(t.projectId, t.label)],
);

export const secretVersions = pgTable(
  'secret_versions',
  {
    secretId: uuid('secret_id')
      .notNull()
      .references(() => secrets.id, { onDelete: 'cascade' }),
    version: integer('version').notNull(),
    /** Encrypted on a client with the project key. Opaque to the server. */
    ciphertext: text('ciphertext').notNull(),
    createdBy: uuid('created_by').references(() => users.id, { onDelete: 'set null' }),
    createdAt: createdAt(),
  },
  (t) => [primaryKey({ columns: [t.secretId, t.version] })],
);

/**
 * A one-time share link. The content is encrypted under a key that exists only in the
 * link's #fragment; the row is deleted when the link is opened, revoked or expires.
 */
export const secretShares = pgTable(
  'secret_shares',
  {
    /** Chosen by the creating client so it can be bound into the ciphertext. */
    id: uuid('id').primaryKey(),
    projectId: uuid('project_id')
      .notNull()
      .references(() => projects.id, { onDelete: 'cascade' }),
    /** Deleting the secret kills its links. Null on links with several items, see below. */
    secretId: uuid('secret_id').references(() => secrets.id, { onDelete: 'cascade' }),
    createdBy: uuid('created_by')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    ciphertext: text('ciphertext').notNull(),
    /** 1: key in the link only. 2: also needs the passcode the sender set. */
    version: integer('version').notNull().default(1),
    /** v2: SHA-256 of the passcode verifier. The passcode itself never reaches the server. */
    verifierHash: text('verifier_hash'),
    /** v2: wrong passcodes so far; the link is destroyed at the limit. */
    failedAttempts: integer('failed_attempts').notNull().default(0),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
    createdAt: createdAt(),
  },
  (t) => [
    index('secret_shares_creator_idx').on(t.createdBy),
    index('secret_shares_expires_idx').on(t.expiresAt),
  ],
);

/** The secrets a v2 link carries something from. Deleting any of them kills the link. */
export const secretShareItems = pgTable(
  'secret_share_items',
  {
    shareId: uuid('share_id')
      .notNull()
      .references(() => secretShares.id, { onDelete: 'cascade' }),
    secretId: uuid('secret_id')
      .notNull()
      .references(() => secrets.id, { onDelete: 'cascade' }),
  },
  (t) => [
    primaryKey({ columns: [t.shareId, t.secretId] }),
    index('secret_share_items_secret_idx').on(t.secretId),
  ],
);

export const auditLog = pgTable(
  'audit_log',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    actorId: uuid('actor_id').references(() => users.id, { onDelete: 'set null' }),
    /** The actor's email when the event happened; survives account deletion. */
    actorEmail: text('actor_email'),
    via: text('via').notNull(),
    action: text('action').notNull(),
    /** Kept when the project is deleted, so the org log still holds its history. */
    projectId: uuid('project_id').references(() => projects.id, { onDelete: 'set null' }),
    /** The project's name when the event happened; survives deletion and renames. */
    projectName: text('project_name'),
    orgId: uuid('org_id').references(() => organizations.id, { onDelete: 'cascade' }),
    target: text('target'),
    ip: text('ip'),
    createdAt: createdAt(),
  },
  (t) => [
    index('audit_project_idx').on(t.projectId, t.createdAt),
    index('audit_org_idx').on(t.orgId, t.createdAt),
  ],
);

/**
 * A file attached to a secret. The bytes are encrypted under the attachment's own data key,
 * which is wrapped under the project key, so a key rotation only re-wraps the small key.
 */
export const secretAttachments = pgTable(
  'secret_attachments',
  {
    /** Chosen by the creating client so it can be bound into the ciphertext. */
    id: uuid('id').primaryKey(),
    secretId: uuid('secret_id')
      .notNull()
      .references(() => secrets.id, { onDelete: 'cascade' }),
    projectId: uuid('project_id')
      .notNull()
      .references(() => projects.id, { onDelete: 'cascade' }),
    wrappedKey: text('wrapped_key').notNull(),
    keyVersion: integer('key_version').notNull(),
    /** Encrypted file name and type. */
    meta: text('meta').notNull(),
    ciphertext: text('ciphertext').notNull(),
    size: integer('size').notNull(),
    createdBy: uuid('created_by').references(() => users.id, { onDelete: 'set null' }),
    createdAt: createdAt(),
  },
  (t) => [
    index('secret_attachments_secret_idx').on(t.secretId),
    index('secret_attachments_project_idx').on(t.projectId),
  ],
);

export const favorites = pgTable(
  'favorites',
  {
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    secretId: uuid('secret_id')
      .notNull()
      .references(() => secrets.id, { onDelete: 'cascade' }),
    createdAt: createdAt(),
  },
  (t) => [primaryKey({ columns: [t.userId, t.secretId] })],
);

/** People who get an email when something in a project changes. */
export const projectWatches = pgTable(
  'project_watches',
  {
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    projectId: uuid('project_id')
      .notNull()
      .references(() => projects.id, { onDelete: 'cascade' }),
    createdAt: createdAt(),
  },
  (t) => [
    primaryKey({ columns: [t.userId, t.projectId] }),
    index('project_watches_project_idx').on(t.projectId),
  ],
);

export const orgWebhooks = pgTable(
  'org_webhooks',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    orgId: uuid('org_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'cascade' }),
    url: text('url').notNull(),
    events: jsonb('events').$type<WebhookEvent[]>().notNull(),
    /** HMAC signing secret, sealed with APP_ENCRYPTION_KEY. */
    secretEnc: text('secret_enc').notNull(),
    enabled: boolean('enabled').notNull().default(true),
    lastStatus: integer('last_status'),
    lastError: text('last_error'),
    lastDeliveryAt: timestamp('last_delivery_at', { withTimezone: true }),
    createdBy: uuid('created_by').references(() => users.id, { onDelete: 'set null' }),
    createdAt: createdAt(),
  },
  (t) => [index('org_webhooks_org_idx').on(t.orgId)],
);

/** Emails and webhook calls waiting to be delivered. Never holds secret material. */
export const outbox = pgTable(
  'outbox',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    kind: text('kind').$type<'email' | 'webhook'>().notNull(),
    payload: jsonb('payload').$type<Record<string, unknown>>().notNull(),
    attempts: integer('attempts').notNull().default(0),
    nextAttemptAt: timestamp('next_attempt_at', { withTimezone: true }).notNull().defaultNow(),
    createdAt: createdAt(),
  },
  (t) => [index('outbox_next_idx').on(t.nextAttemptAt)],
);
