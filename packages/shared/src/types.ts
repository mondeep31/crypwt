import type { KdfParamsDto, Role } from './schemas';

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

export interface Project {
  id: string;
  name: string;
  description: string;
  keyVersion: number;
  needsRotation: boolean;
  role: Role;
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
  actorEmail: string | null;
  via: string;
  target: string | null;
  createdAt: string;
}

export interface ApiErrorBody {
  error: { code: string; message: string };
}
