import type { KdfParamsDto, OrgRole, Role } from './schemas';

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

export interface Org {
  id: string;
  name: string;
  role: OrgRole;
  projectCount: number;
  memberCount: number;
  /** An org always keeps at least one owner, so the last one cannot leave. */
  ownerCount: number;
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
  createdAt: string;
}

export interface SecretMeta {
  id: string;
  projectId: string;
  label: string;
  type: string;
  version: number;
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
}

export interface AuditEntry {
  id: string;
  action: string;
  projectName?: string | null;
  actorEmail: string | null;
  via: string;
  target: string | null;
  createdAt: string;
}

export interface ApiErrorBody {
  error: { code: string; message: string };
}
