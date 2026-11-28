import type {
  AddAttachmentRequest,
  AddPasskeyRequest,
  CreateWebhookRequest,
  UpdateWebhookRequest,
  OrgTemplate,
  UpdateOrgRequest,
  CreateShareRequest,
  ChangePasswordRequest,
  PasskeyAssertionJSON,
  CreateOrgRequest,
  OrgMemberRequest,
  OrgRole,
  CreateProjectRequest,
  CreateSecretRequest,
  CreateTokenRequest,
  LoginRequest,
  CliLoginApproveRequest,
  CliLoginPollRequest,
  CliLoginStartRequest,
  RecoverCompleteRequest,
  RegisterRequest,
  RotateProjectRequest,
  RotateRecoveryKeyRequest,
  ShareRequest,
  UpdateProjectRequest,
  UpdateSecretRequest,
  AssignableRole,
} from './schemas';
import type {
  Account,
  AdminUser,
  AttachmentInfo,
  AttachmentWithValue,
  WatchedProject,
  WebhookCreated,
  WebhookInfo,
  ApiErrorBody,
  ApiTokenInfo,
  AuditFilters,
  AuditPage,
  AuditQuery,
  AuthResponse,
  CliLoginInfo,
  CliLoginPoll,
  CliLoginStart,
  PasskeyAssertionOptions,
  PasskeyInfo,
  PasskeyLoginResponse,
  PasskeyRegistrationOptions,
  PasskeyUnlock,
  ShareLinkCreated,
  ShareLinkInfo,
  ShareLinkStatus,
  KeyRequest,
  MembersResponse,
  Org,
  OrgMembersResponse,
  OrgShareResponse,
  PreloginResponse,
  Project,
  RecoverStartResponse,
  RotationMaterial,
  SecretMeta,
  SecretVersionMeta,
  SecretWithValue,
  SessionInfo,
  UnlockGrant,
  ShareResponse,
  SignupMode,
} from './types';

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

export interface ApiClientOptions {
  /** e.g. `https://vault.example.com` for the CLI, `/api` for the dashboard. */
  baseUrl: string;
  /** Bearer token for CLI sessions. Omit in the browser, which uses the session cookie. */
  token?: () => string | undefined;
  fetch?: typeof fetch;
  userAgent?: string;
}

export type ApiClient = ReturnType<typeof createApiClient>;

export function createApiClient(options: ApiClientOptions) {
  const doFetch = options.fetch ?? globalThis.fetch.bind(globalThis);
  const base = options.baseUrl.replace(/\/+$/, '');

  async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
    const headers: Record<string, string> = { accept: 'application/json' };
    if (body !== undefined) headers['content-type'] = 'application/json';
    const token = options.token?.();
    if (token) headers.authorization = `Bearer ${token}`;
    if (options.userAgent) headers['user-agent'] = options.userAgent;

    let response: Response;
    try {
      response = await doFetch(`${base}${path}`, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        credentials: 'same-origin',
        cache: 'no-store',
      });
    } catch {
      throw new ApiError(0, 'network_error', 'could not reach the server');
    }
    if (response.status === 204) return undefined as T;
    const text = await response.text();
    let parsed: unknown;
    try {
      parsed = text ? JSON.parse(text) : undefined;
    } catch {
      parsed = undefined;
    }
    if (!response.ok) {
      const error = (parsed as ApiErrorBody | undefined)?.error;
      throw new ApiError(
        response.status,
        error?.code ?? 'http_error',
        error?.message ?? `request failed with status ${response.status}`,
      );
    }
    return parsed as T;
  }

  const get = <T>(path: string) => request<T>('GET', path);
  const post = <T>(path: string, body?: unknown) => request<T>('POST', path, body ?? {});
  const o = (orgId: string) => `/v1/orgs/${encodeURIComponent(orgId)}`;
  const p = (projectId: string) => `/v1/projects/${encodeURIComponent(projectId)}`;

  return {
    auth: {
      signupMode: () => get<{ mode: SignupMode }>('/v1/auth/signup-mode'),
      prelogin: (email: string) => post<PreloginResponse>('/v1/auth/prelogin', { email }),
      register: (body: RegisterRequest) => post<AuthResponse>('/v1/auth/register', body),
      passkeyOptions: () => post<PasskeyAssertionOptions>('/v1/auth/passkey/options', {}),
      passkeyLogin: (challengeId: string, credential: PasskeyAssertionJSON) =>
        post<PasskeyLoginResponse>('/v1/auth/passkey/login', {
          challengeId,
          credential,
          client: 'web',
        }),
      login: (body: LoginRequest) => post<AuthResponse>('/v1/auth/login', body),
      logout: () => post<void>('/v1/auth/logout'),
      /** Starts a browser-approved CLI login; nothing secret is sent. */
      cliLoginStart: (body: CliLoginStartRequest) =>
        post<CliLoginStart>('/v1/auth/cli-login', body),
      cliLoginPoll: (body: CliLoginPollRequest) =>
        post<CliLoginPoll>('/v1/auth/cli-login/poll', body),
      recoverStart: (email: string, recoveryAuthKey: string) =>
        post<RecoverStartResponse>('/v1/auth/recover/start', { email, recoveryAuthKey }),
      recoverComplete: (body: RecoverCompleteRequest) =>
        post<void>('/v1/auth/recover/complete', body),
    },
    account: {
      get: () => get<Account>('/v1/account'),
      update: (body: { confirmAgentShares: boolean }) =>
        request<Account>('PATCH', '/v1/account', body),
      changePassword: (body: ChangePasswordRequest) => post<void>('/v1/account/password', body),
      passkeys: () => get<{ passkeys: PasskeyInfo[] }>('/v1/account/passkeys'),
      passkeyRegistrationOptions: () =>
        post<PasskeyRegistrationOptions>('/v1/account/passkeys/options', {}),
      addPasskey: (body: AddPasskeyRequest) => post<PasskeyInfo>('/v1/account/passkeys', body),
      removePasskey: (id: string) => request<void>('DELETE', `/v1/account/passkeys/${id}`),
      passkeyUnlockOptions: () =>
        post<PasskeyAssertionOptions>('/v1/account/passkeys/unlock/options', {}),
      passkeyUnlock: (challengeId: string, credential: PasskeyAssertionJSON) =>
        post<PasskeyUnlock>('/v1/account/passkeys/unlock', { challengeId, credential }),
      rotateRecoveryKey: (body: RotateRecoveryKeyRequest) =>
        post<void>('/v1/account/recovery-key', body),
      /** Starts a fresh unlock window for this browser session; the previous key stops working. */
      createUnlockGrant: () => post<UnlockGrant>('/v1/account/unlock'),
      unlockGrant: () => get<{ grant: UnlockGrant | null }>('/v1/account/unlock'),
      endUnlockGrant: () => request<void>('DELETE', '/v1/account/unlock'),
      cliLogin: (code: string) =>
        get<CliLoginInfo>(`/v1/account/cli-login/${encodeURIComponent(code)}`),
      approveCliLogin: (code: string, body: CliLoginApproveRequest) =>
        post<void>(`/v1/account/cli-login/${encodeURIComponent(code)}/approve`, body),
      denyCliLogin: (code: string) =>
        post<void>(`/v1/account/cli-login/${encodeURIComponent(code)}/deny`),
      sessions: () => get<{ sessions: SessionInfo[] }>('/v1/account/sessions'),
      revokeSession: (id: string) => request<void>('DELETE', `/v1/account/sessions/${id}`),
      totpSetup: () => post<{ secret: string; uri: string }>('/v1/account/totp/setup'),
      totpEnable: (code: string) =>
        post<{ recoveryCodes: string[] }>('/v1/account/totp/enable', { code }),
      totpDisable: (authKey: string, code: string) =>
        post<void>('/v1/account/totp/disable', { authKey, code }),
      tokens: () => get<{ tokens: ApiTokenInfo[] }>('/v1/account/tokens'),
      createToken: (body: CreateTokenRequest) =>
        post<{ token: string; info: ApiTokenInfo }>('/v1/account/tokens', body),
      revokeToken: (id: string) => request<void>('DELETE', `/v1/account/tokens/${id}`),
      watches: () => get<{ watches: WatchedProject[] }>('/v1/account/watches'),
      /** Permanently deletes this account. Needs the master password. */
      delete: (authKey: string) => post<void>('/v1/account/delete', { authKey }),
    },
    admin: {
      invite: (email: string) => post<ShareResponse>('/v1/admin/invites', { email }),
      users: () => get<{ users: AdminUser[] }>('/v1/admin/users'),
      disableUser: (id: string) =>
        post<AdminUser>(`/v1/admin/users/${encodeURIComponent(id)}/disable`),
      enableUser: (id: string) =>
        post<AdminUser>(`/v1/admin/users/${encodeURIComponent(id)}/enable`),
      deleteUser: (id: string) =>
        request<void>('DELETE', `/v1/admin/users/${encodeURIComponent(id)}`),
    },
    orgs: {
      list: () => get<{ orgs: Org[] }>('/v1/orgs'),
      get: (id: string) => get<Org>(o(id)),
      create: (body: CreateOrgRequest) => post<Org>('/v1/orgs', body),
      update: (id: string, body: UpdateOrgRequest) => request<Org>('PATCH', o(id), body),
      templates: (id: string) => get<{ templates: OrgTemplate[] }>(`${o(id)}/templates`),
      setTemplates: (id: string, templates: OrgTemplate[]) =>
        request<{ templates: OrgTemplate[] }>('PUT', `${o(id)}/templates`, { templates }),
      webhooks: (id: string) => get<{ webhooks: WebhookInfo[] }>(`${o(id)}/webhooks`),
      addWebhook: (id: string, body: CreateWebhookRequest) =>
        post<WebhookCreated>(`${o(id)}/webhooks`, body),
      removeWebhook: (id: string, webhookId: string) =>
        request<void>('DELETE', `${o(id)}/webhooks/${webhookId}`),
      testWebhook: (id: string, webhookId: string) =>
        post<WebhookInfo>(`${o(id)}/webhooks/${webhookId}/test`),
      updateWebhook: (id: string, webhookId: string, body: UpdateWebhookRequest) =>
        request<WebhookInfo>('PATCH', `${o(id)}/webhooks/${webhookId}`, body),
      /** Replaces the signing secret; the new one is returned once. */
      rotateWebhookSecret: (id: string, webhookId: string) =>
        post<WebhookCreated>(`${o(id)}/webhooks/${webhookId}/rotate-secret`),
      remove: (id: string) => request<void>('DELETE', o(id)),
      audit: (id: string, query: AuditQuery = {}) => {
        const params = new URLSearchParams();
        for (const [key, value] of Object.entries(query)) {
          if (value !== undefined && value !== '') params.set(key, String(value));
        }
        const search = params.size > 0 ? `?${params}` : '';
        return get<AuditPage>(`${o(id)}/audit${search}`);
      },
      auditFilters: (id: string) => get<AuditFilters>(`${o(id)}/audit/filters`),
      members: (id: string) => get<OrgMembersResponse>(`${o(id)}/members`),
      addMember: (id: string, body: OrgMemberRequest) =>
        post<OrgShareResponse>(`${o(id)}/members`, body),
      setMemberRole: (id: string, userId: string, role: OrgRole) =>
        request<void>('PATCH', `${o(id)}/members/${userId}`, { role }),
      removeMember: (id: string, userId: string) =>
        request<void>('DELETE', `${o(id)}/members/${userId}`),
      revokeInvite: (id: string, inviteId: string) =>
        request<void>('DELETE', `${o(id)}/invites/${inviteId}`),
    },
    projects: {
      list: (orgId?: string) =>
        get<{ projects: Project[] }>(
          `/v1/projects${orgId ? `?orgId=${encodeURIComponent(orgId)}` : ''}`,
        ),
      get: (id: string) => get<Project>(p(id)),
      create: (body: CreateProjectRequest) => post<Project>('/v1/projects', body),
      update: (id: string, body: UpdateProjectRequest) => request<Project>('PATCH', p(id), body),
      remove: (id: string) => request<void>('DELETE', p(id)),
      rotationMaterial: (id: string) => get<RotationMaterial>(`${p(id)}/rotation`),
      rotate: (id: string, body: RotateProjectRequest) => post<Project>(`${p(id)}/rotation`, body),
      watch: (id: string) => request<void>('PUT', `${p(id)}/watch`, {}),
      unwatch: (id: string) => request<void>('DELETE', `${p(id)}/watch`),
    },
    members: {
      list: (projectId: string) => get<MembersResponse>(`${p(projectId)}/members`),
      share: (projectId: string, body: ShareRequest) =>
        post<ShareResponse>(`${p(projectId)}/members`, body),
      setRole: (projectId: string, userId: string, role: AssignableRole) =>
        request<void>('PATCH', `${p(projectId)}/members/${userId}`, { role }),
      remove: (projectId: string, userId: string) =>
        request<void>('DELETE', `${p(projectId)}/members/${userId}`),
      revokeInvite: (projectId: string, inviteId: string) =>
        request<void>('DELETE', `${p(projectId)}/invites/${inviteId}`),
      fulfilKey: (
        projectId: string,
        userId: string,
        wrappedProjectKey: string,
        keyVersion: number,
      ) =>
        request<void>('PUT', `${p(projectId)}/members/${userId}/key`, {
          wrappedProjectKey,
          keyVersion,
        }),
      keyRequests: () => get<{ requests: KeyRequest[] }>('/v1/key-requests'),
    },
    shares: {
      create: (projectId: string, body: CreateShareRequest) =>
        post<ShareLinkCreated>(`${p(projectId)}/shares`, body),
      mine: () => get<{ shares: ShareLinkInfo[] }>('/v1/shares'),
      revoke: (id: string) => request<void>('DELETE', `/v1/shares/${id}`),
      /** Public: whether a link can still be opened. Does not use it up. */
      status: (id: string) => get<ShareLinkStatus>(`/v1/shares/${id}/status`),
      /** Public: returns the content once and deletes it. */
      open: (id: string, verifier?: string) =>
        post<{ ciphertext: string }>(`/v1/shares/${id}/open`, verifier ? { verifier } : {}),
    },
    secrets: {
      list: (projectId: string) => get<{ secrets: SecretMeta[] }>(`${p(projectId)}/secrets`),
      listWithValues: (projectId: string, type?: string) =>
        get<{ secrets: SecretWithValue[] }>(
          `${p(projectId)}/secrets?values=1${type ? `&type=${encodeURIComponent(type)}` : ''}`,
        ),
      get: (projectId: string, secretId: string, version?: number) =>
        get<SecretWithValue>(
          `${p(projectId)}/secrets/${secretId}${version ? `?version=${version}` : ''}`,
        ),
      create: (projectId: string, body: CreateSecretRequest) =>
        post<SecretMeta>(`${p(projectId)}/secrets`, body),
      update: (projectId: string, secretId: string, body: UpdateSecretRequest) =>
        request<SecretMeta>('PATCH', `${p(projectId)}/secrets/${secretId}`, body),
      remove: (projectId: string, secretId: string) =>
        request<void>('DELETE', `${p(projectId)}/secrets/${secretId}`),
      versions: (projectId: string, secretId: string) =>
        get<{ versions: SecretVersionMeta[] }>(`${p(projectId)}/secrets/${secretId}/versions`),
      favorite: (projectId: string, secretId: string) =>
        request<void>('PUT', `${p(projectId)}/secrets/${secretId}/favorite`, {}),
      unfavorite: (projectId: string, secretId: string) =>
        request<void>('DELETE', `${p(projectId)}/secrets/${secretId}/favorite`),
    },
    attachments: {
      list: (projectId: string, secretId: string) =>
        get<{ attachments: AttachmentInfo[] }>(`${p(projectId)}/secrets/${secretId}/attachments`),
      get: (projectId: string, secretId: string, attachmentId: string) =>
        get<AttachmentWithValue>(`${p(projectId)}/secrets/${secretId}/attachments/${attachmentId}`),
      add: (projectId: string, secretId: string, body: AddAttachmentRequest) =>
        post<AttachmentInfo>(`${p(projectId)}/secrets/${secretId}/attachments`, body),
      remove: (projectId: string, secretId: string, attachmentId: string) =>
        request<void>('DELETE', `${p(projectId)}/secrets/${secretId}/attachments/${attachmentId}`),
    },
  };
}
