import type { KdfParamsDto, OrgPolicy, OrgRole, OrgTemplate, Role, WebhookEvent } from './schemas';

export type SignupMode = 'first_user' | 'open' | 'invite_only';
export type GrantChannel = 'web' | 'cli' | 'mcp';
export type MemberStatus = 'active' | 'pending_key';

export interface PreloginResponse {
  kdfSalt: string;
  kdfParams: KdfParamsDto;
}

export interface Account {
  id: string;
  email: string;
  isAdmin: boolean;
  publicKey: string;
  wrappedPrivateKey: string;
  wrappedAccountKey: string;
  kdfSalt: string;
  kdfParams: KdfParamsDto;
  totpEnabled: boolean;
  confirmAgentShares: boolean;
  createdAt: string;
}

/** A started `crypwt login`: what the person opens, and what the CLI polls with. */
export interface CliLoginStart {
  /** Shown in the terminal and on the approval page, so the two can be compared. */
  code: string;
  pollSecret: string;
  verifyUrl: string;
  expiresAt: string;
  intervalMs: number;
}

/** What the approval page shows about a waiting CLI login. */
export interface CliLoginInfo {
  code: string;
  deviceName: string;
  /** The CLI's one-time X25519 public key, to seal the account key to. */
  publicKey: string;
  ip: string;
  createdAt: string;
  expiresAt: string;
}

export type CliLoginPoll =
  | { status: 'pending' }
  | { status: 'denied' }
  | {
      status: 'approved';
      account: Account;
      /** The CLI session token and the account key, each sealed to the CLI's public key. */
      sealedToken: string;
      sealedAccountKey: string;
    };

export interface AuthResponse {
  account: Account;
  /** Present for CLI logins only. Web sessions live in an HttpOnly cookie. */
  token?: string;
}

export interface RecoverStartResponse {
  recoveryToken: string;
  recoveryWrappedAccountKey: string;
}

/**
 * Server half of a web unlock: a key that opens the browser's stored copy of the account key.
 * `expiresInMs` is relative so the client's clock does not matter.
 */
export interface UnlockGrant {
  key: string;
  expiresAt: string;
  expiresInMs: number;
}

export interface PasskeyInfo {
  id: string;
  name: string;
  /** Synced by its provider (e.g. iCloud Keychain), so it works on the person's other devices. */
  backedUp: boolean;
  createdAt: string;
  lastUsedAt: string | null;
}

export interface PasskeyDescriptor {
  /** base64url credential id. */
  id: string;
  transports: string[];
}

/** What a browser needs to create a passkey. Binary values are base64url. */
export interface PasskeyRegistrationOptions {
  challengeId: string;
  challenge: string;
  rpId: string;
  rpName: string;
  user: { id: string; name: string; displayName: string };
  /** Passkeys this account already has, so the same authenticator is not added twice. */
  excludeCredentials: PasskeyDescriptor[];
  timeoutMs: number;
}

/** What a browser needs to use a passkey. An empty list lets the person pick any of theirs. */
export interface PasskeyAssertionOptions {
  challengeId: string;
  challenge: string;
  rpId: string;
  allowCredentials: PasskeyDescriptor[];
  timeoutMs: number;
}

/** The passkey's copy of the account key, opened in the browser with its PRF output. */
export interface PasskeyUnlock {
  credentialId: string;
  wrappedAccountKey: string;
}

export interface PasskeyLoginResponse extends AuthResponse {
  passkey: PasskeyUnlock;
}

/** An active one-time link, as its creator sees it. */
export interface ShareLinkInfo {
  id: string;
  projectId: string;
  projectName: string;
  secretId: string;
  /** The secret's label, or a summary of several. */
  label: string;
  itemCount: number;
  passcode: boolean;
  expiresAt: string;
  createdAt: string;
}

export interface ShareLinkCreated {
  info: ShareLinkInfo;
  /** The link without its key; the client appends `#<key>`, which the server never sees. */
  url: string;
}

/** What anyone holding a link may learn before opening it. */
export interface ShareLinkStatus {
  expiresAt: string;
  sharedBy: string | null;
  /** The opener must enter the passcode the sender set. */
  needsPasscode: boolean;
  itemCount: number;
}

export interface SessionInfo {
  id: string;
  kind: 'web' | 'cli';
  current: boolean;
  ip: string | null;
  userAgent: string | null;
  createdAt: string;
  lastUsedAt: string;
  expiresAt: string;
}

export interface ApiTokenInfo {
  id: string;
  name: string;
  scopes: string[];
  createdAt: string;
  lastUsedAt: string | null;
  expiresAt: string | null;
}

/** A user as an instance admin sees them. Holds no key material. */
export interface AdminUser {
  id: string;
  email: string;
  isAdmin: boolean;
  totpEnabled: boolean;
  passkeys: number;
  orgs: number;
  projects: number;
  /** Projects where this person is the only owner holding the key; they block deletion. */
  soleKeyedOwnerOf: string[];
  /** Organizations where this person is the only owner; they block deletion. */
  soleOrgOwnerOf: string[];
  lastActiveAt: string | null;
  disabledAt: string | null;
  createdAt: string;
}

export interface Org {
  id: string;
  name: string;
  role: OrgRole;
  projectCount: number;
  memberCount: number;
  /** An org always keeps at least one owner, so the last one cannot leave. */
  ownerCount: number;
  /** A personal vault: one owner, cannot be shared, renamed or deleted. */
  personal: boolean;
  policy: OrgPolicy;
  createdAt: string;
}

export interface OrgMember {
  userId: string;
  email: string;
  role: OrgRole;
  /** Projects in this org the person is a member of. */
  projectCount: number;
  createdAt: string;
}

export interface OrgInvite {
  id: string;
  email: string;
  role: OrgRole;
  createdAt: string;
  expiresAt: string;
}

export interface OrgMembersResponse {
  members: OrgMember[];
  invites: OrgInvite[];
}

export interface OrgShareResponse {
  outcome: 'added' | 'invited';
  email: string;
  role: OrgRole;
  inviteUrl?: string;
  emailed?: boolean;
}

/**
 * `member`: the caller is a member of the project and (once keyed) can decrypt it.
 * `org_owner`: the caller owns the organization but is not a project member; they
 * can manage the project but hold no key, so `role` is null.
 */
export type ProjectAccess = 'member' | 'org_owner';

export interface Project {
  id: string;
  orgId: string;
  orgName: string;
  name: string;
  description: string;
  keyVersion: number;
  needsRotation: boolean;
  access: ProjectAccess;
  /** The caller's project role, or null for an org owner who is not a member. */
  role: Role | null;
  /** The caller's role in the owning organization. */
  orgRole: OrgRole | null;
  status: MemberStatus;
  /** Null until a member's client has handed this user the project key. */
  wrappedProjectKey: string | null;
  secretCount: number;
  memberCount: number;
  /** Whether the caller gets an email when something in the project changes. */
  watching?: boolean;
  /** Set when the project lives in the caller's personal vault. */
  personal?: boolean;
  createdAt: string;
}

export interface Member {
  userId: string;
  email: string;
  role: Role;
  status: MemberStatus;
  publicKey: string;
  grantedVia: GrantChannel;
  createdAt: string;
}

export interface Invite {
  id: string;
  email: string;
  role: Role;
  via: GrantChannel;
  createdAt: string;
  /** An expired invite no longer works; cancel it and invite again. */
  expiresAt: string;
}

export interface MembersResponse {
  members: Member[];
  invites: Invite[];
}

export interface ShareResponse {
  /** `shared`: existing user, key handover pending. `invited`: no account yet. */
  outcome: 'shared' | 'invited';
  email: string;
  role: Role;
  /** Registration link for an invited email. Returned once; deliver it to the recipient. */
  inviteUrl?: string;
  emailed?: boolean;
}

export interface KeyRequest {
  projectId: string;
  projectName: string;
  keyVersion: number;
  userId: string;
  email: string;
  role: Role;
  publicKey: string;
  grantedVia: GrantChannel;
  grantedByEmail: string | null;
  /** The org requires a person to approve this grant before the key is handed over. */
  confirmRequired?: boolean;
  createdAt: string;
}

export interface SecretMeta {
  id: string;
  projectId: string;
  label: string;
  type: string;
  version: number;
  /** Starred by the caller. */
  favorite?: boolean;
  attachmentCount?: number;
  createdAt: string;
  updatedAt: string;
}

export interface SecretWithValue extends SecretMeta {
  ciphertext: string;
  keyVersion: number;
}

export interface SecretVersionMeta {
  version: number;
  createdAt: string;
  createdByEmail: string | null;
}

export interface RotationMaterial {
  keyVersion: number;
  members: { userId: string; email: string; publicKey: string }[];
  secrets: { secretId: string; version: number; ciphertext: string }[];
  attachments: { id: string; secretId: string; wrappedKey: string }[];
}

export interface AttachmentInfo {
  id: string;
  secretId: string;
  /** Plaintext size in bytes. */
  size: number;
  /** Data key wrapped under the project key at `keyVersion`. */
  wrappedKey: string;
  keyVersion: number;
  /** File name and type, encrypted under the data key. */
  meta: string;
  createdByEmail: string | null;
  createdAt: string;
}

export interface AttachmentWithValue extends AttachmentInfo {
  ciphertext: string;
}

export interface WebhookInfo {
  id: string;
  url: string;
  events: WebhookEvent[];
  enabled: boolean;
  lastStatus: number | null;
  lastError: string | null;
  lastDeliveryAt: string | null;
  createdAt: string;
}

export interface WebhookCreated {
  webhook: WebhookInfo;
  /** HMAC signing secret. Shown once. */
  secret: string;
}

export interface WatchedProject {
  projectId: string;
  projectName: string;
  orgId: string;
  orgName: string;
}

export type { OrgTemplate };

export interface AuditEntry {
  id: string;
  action: string;
  /** Null for org-level events, and for events of a project that has since been deleted. */
  projectId: string | null;
  /** The project's name; kept after the project is deleted. */
  projectName: string | null;
  /** Null once the acting account no longer exists. */
  actorId: string | null;
  actorEmail: string | null;
  via: string;
  target: string | null;
  createdAt: string;
}

/**
 * Narrows an org's audit log. `projectName` selects a deleted project's events,
 * which have lost their project id.
 */
export interface AuditQuery {
  projectId?: string;
  projectName?: string;
  actorId?: string;
  /** Id of the last entry already shown; returns the entries after it. */
  before?: string;
  limit?: number;
}

export interface AuditPage {
  entries: AuditEntry[];
  /** Pass as `before` to load the next page; null when there is nothing older. */
  nextCursor: string | null;
}

/** What an org's audit log can be filtered by: projects and people that appear in it. */
export interface AuditFilters {
  projects: { id: string | null; name: string; deleted: boolean }[];
  actors: { id: string; email: string }[];
}

export interface ApiErrorBody {
  error: { code: string; message: string };
}
