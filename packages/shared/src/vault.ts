import {
  decryptSecret,
  derivePasswordKeys,
  encryptSecret,
  generateProjectKey,
  unwrapAccountKey,
  unwrapPrivateKey,
  unwrapProjectKey,
  wipe,
  wrapProjectKey,
} from '@crypwt/crypto';
import type { ApiClient } from './api-client';
import {
  normalizePayload,
  secretPayloadSchema,
  validatePayload,
  type SecretPayload,
} from './secret-types';
import type { CreateShareRequest } from './schemas';
import { sealShare } from './share';
import type { Account, KeyRequest, Project, SecretMeta, SecretWithValue } from './types';

export class PendingKeyError extends Error {
  constructor(projectName: string) {
    super(
      `access to "${projectName}" is waiting for a member to come online and hand over the key`,
    );
    this.name = 'PendingKeyError';
  }
}

export interface DecryptedSecret extends SecretMeta {
  payload: SecretPayload;
}

export interface MaintenanceResult {
  fulfilled: KeyRequest[];
  /** Agent-created shares held back because the account requires confirmation. */
  awaitingConfirmation: KeyRequest[];
  rotated: Project[];
  /** Work that failed this round (e.g. a race with another client); retried next time. */
  failed: {
    projectId: string;
    projectName: string;
    action: 'rotate' | 'handover';
    error: string;
  }[];
}

/**
 * An unlocked vault: holds the account key and private key in memory and performs
 * every operation that needs them. The server only ever receives the results.
 */
export class Vault {
  private readonly projectKeys = new Map<string, Uint8Array>();

  constructor(
    readonly api: ApiClient,
    public account: Account,
    private readonly accountKey: Uint8Array,
    private readonly privateKey: Uint8Array,
  ) {}

  static async unlock(api: ApiClient, account: Account, password: string): Promise<Vault> {
    const { kek } = await derivePasswordKeys(password, account.kdfSalt, account.kdfParams);
    const accountKey = unwrapAccountKey(kek, account.wrappedAccountKey);
    wipe(kek);
    return Vault.fromAccountKey(api, account, accountKey);
  }

  static fromAccountKey(api: ApiClient, account: Account, accountKey: Uint8Array): Vault {
    return new Vault(
      api,
      account,
      accountKey,
      unwrapPrivateKey(accountKey, account.wrappedPrivateKey),
    );
  }

  /** For clients that persist the unlocked state, e.g. the CLI in the OS keychain. */
  exportAccountKey(): Uint8Array {
    return this.accountKey.slice();
  }

  lock(): void {
    wipe(this.accountKey, this.privateKey, ...this.projectKeys.values());
    this.projectKeys.clear();
  }

  projectKey(project: Project): Uint8Array {
    const cacheKey = `${project.id}:${project.keyVersion}`;
    const cached = this.projectKeys.get(cacheKey);
    if (cached) return cached;
    if (!project.wrappedProjectKey) throw new PendingKeyError(project.name);
    const key = unwrapProjectKey(
      this.privateKey,
      project.wrappedProjectKey,
      project.id,
      project.keyVersion,
    );
    this.projectKeys.set(cacheKey, key);
    return key;
  }

  async createProject(orgId: string, name: string, description = ''): Promise<Project> {
    const id = crypto.randomUUID();
    const projectKey = generateProjectKey();
    const project = await this.api.projects.create({
      id,
      orgId,
      name,
      description,
      wrappedProjectKey: wrapProjectKey(this.account.publicKey, projectKey, id, 1),
    });
    this.projectKeys.set(`${id}:1`, projectKey);
    return project;
  }

  decrypt(project: Project, secret: SecretWithValue): DecryptedSecret {
    if (secret.keyVersion !== project.keyVersion) {
      throw new Error('project key changed, reload the project and retry');
    }
    const raw = decryptSecret(
      this.projectKey(project),
      { projectId: project.id, secretId: secret.id, version: secret.version },
      secret.ciphertext,
    );
    const { ciphertext: _ciphertext, keyVersion: _keyVersion, ...meta } = secret;
    return { ...meta, payload: secretPayloadSchema.parse(raw) };
  }

  async readSecret(project: Project, secretId: string, version?: number): Promise<DecryptedSecret> {
    return this.decrypt(project, await this.api.secrets.get(project.id, secretId, version));
  }

  async readAll(project: Project, type?: string): Promise<DecryptedSecret[]> {
    const { secrets } = await this.api.secrets.listWithValues(project.id, type);
    return secrets.map((secret) => this.decrypt(project, secret));
  }

  async createSecret(
    project: Project,
    input: { label: string; type: string; payload: SecretPayload },
  ): Promise<SecretMeta> {
    const payload = prepare(input.type, input.payload);
    const id = crypto.randomUUID();
    return this.api.secrets.create(project.id, {
      id,
      label: input.label,
      type: input.type,
      keyVersion: project.keyVersion,
      ciphertext: encryptSecret(
        this.projectKey(project),
        { projectId: project.id, secretId: id, version: 1 },
        payload,
      ),
    });
  }

  async updateSecret(
    project: Project,
    secret: SecretMeta,
    changes: { label?: string; payload?: SecretPayload },
  ): Promise<SecretMeta> {
    let value;
    if (changes.payload) {
      const payload = prepare(secret.type, changes.payload);
      const version = secret.version + 1;
      value = {
        version,
        keyVersion: project.keyVersion,
        ciphertext: encryptSecret(
          this.projectKey(project),
          { projectId: project.id, secretId: secret.id, version },
          payload,
        ),
      };
    }
    return this.api.secrets.update(project.id, secret.id, { label: changes.label, value });
  }

  /**
   * Creates a one-time link to the current version of a secret. The returned link holds
   * its key after the `#`; the server stores only what that key encrypts.
   */
  async shareSecret(
    project: Project,
    secretId: string,
    expiresInHours: CreateShareRequest['expiresInHours'],
  ): Promise<{ link: string; expiresAt: string }> {
    const secret = await this.readSecret(project, secretId);
    const sealed = sealShare({ label: secret.label, type: secret.type, payload: secret.payload });
    const created = await this.api.shares.create(project.id, {
      id: sealed.id,
      secretId,
      ciphertext: sealed.ciphertext,
      expiresInHours,
    });
    return { link: `${created.url}#${sealed.key}`, expiresAt: created.info.expiresAt };
  }

  /** Hands the project key to members whose access was granted but not yet keyed. */
  async fulfilKeyRequests(
    confirm?: (request: KeyRequest) => Promise<boolean>,
  ): Promise<Pick<MaintenanceResult, 'fulfilled' | 'awaitingConfirmation' | 'failed'>> {
    const { requests } = await this.api.members.keyRequests();
    const fulfilled: KeyRequest[] = [];
    const awaitingConfirmation: KeyRequest[] = [];
    const failed: MaintenanceResult['failed'] = [];
    if (requests.length === 0) return { fulfilled, awaitingConfirmation, failed };

    const { projects } = await this.api.projects.list();
    for (const request of requests) {
      const project = projects.find((candidate) => candidate.id === request.projectId);
      if (!project?.wrappedProjectKey || project.keyVersion !== request.keyVersion) continue;
      if (request.grantedVia === 'mcp' && this.account.confirmAgentShares) {
        if (!confirm || !(await confirm(request))) {
          awaitingConfirmation.push(request);
          continue;
        }
      }
      // One failed handover (say, the grant was revoked meanwhile) must not hold up the rest.
      try {
        const wrapped = wrapProjectKey(
          request.publicKey,
          this.projectKey(project),
          project.id,
          project.keyVersion,
        );
        await this.api.members.fulfilKey(project.id, request.userId, wrapped, project.keyVersion);
        fulfilled.push(request);
      } catch (error) {
        failed.push({
          projectId: project.id,
          projectName: project.name,
          action: 'handover',
          error: error instanceof Error ? error.message : String(error),
        });
      }
    }
    return { fulfilled, awaitingConfirmation, failed };
  }

  /**
   * Replaces the project key after a member was removed: every stored version is
   * re-encrypted and the new key is wrapped for the remaining members, atomically.
   */
  async rotateProject(project: Project): Promise<Project> {
    const material = await this.api.projects.rotationMaterial(project.id);
    if (material.keyVersion !== project.keyVersion) throw new Error('project changed, retry');
    const oldKey = this.projectKey(project);
    const newKey = generateProjectKey();
    const keyVersion = project.keyVersion + 1;
    const rotated = await this.api.projects.rotate(project.id, {
      keyVersion,
      members: material.members.map((member) => ({
        userId: member.userId,
        wrappedProjectKey: wrapProjectKey(member.publicKey, newKey, project.id, keyVersion),
      })),
      secrets: material.secrets.map((secret) => {
        const at = { projectId: project.id, secretId: secret.secretId, version: secret.version };
        return {
          ...at,
          ciphertext: encryptSecret(newKey, at, decryptSecret(oldKey, at, secret.ciphertext)),
        };
      }),
    });
    this.projectKeys.set(`${project.id}:${keyVersion}`, newKey);
    return rotated;
  }

  /** Background duties every client runs after unlocking. */
  async maintain(confirm?: (request: KeyRequest) => Promise<boolean>): Promise<MaintenanceResult> {
    const rotated: Project[] = [];
    const failed: MaintenanceResult['failed'] = [];
    const { projects } = await this.api.projects.list();
    for (const project of projects) {
      // Rotation needs the current key, so only project owners holding it can do it.
      if (project.needsRotation && project.status === 'active' && project.role === 'owner') {
        // Another owner's client may be rotating at the same time; that one wins and
        // this project is skipped, rather than stopping every other project's upkeep.
        try {
          rotated.push(await this.rotateProject(project));
        } catch (error) {
          failed.push({
            projectId: project.id,
            projectName: project.name,
            action: 'rotate',
            error: error instanceof Error ? error.message : String(error),
          });
        }
      }
    }
    const handover = await this.fulfilKeyRequests(confirm);
    return { ...handover, rotated, failed: [...failed, ...handover.failed] };
  }
}

function prepare(type: string, input: SecretPayload): SecretPayload {
  const payload = normalizePayload(type, secretPayloadSchema.parse(input));
  const problem = validatePayload(type, payload);
  if (problem) throw new Error(problem);
  return payload;
}
