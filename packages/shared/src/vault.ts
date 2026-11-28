import {
  decryptAttachment,
  decryptAttachmentMeta,
  decryptSecret,
  derivePasswordKeys,
  encryptAttachment,
  encryptAttachmentMeta,
  encryptSecret,
  generateProjectKey,
  newAttachmentKey,
  unwrapAccountKey,
  unwrapAttachmentKey,
  unwrapPrivateKey,
  unwrapProjectKey,
  wipe,
  wrapAttachmentKey,
  wrapProjectKey,
} from '@crypwt/crypto';
import type { ApiClient } from './api-client';
import { prepareItems, type ImportItem } from './import/common';
import { toBase64, type ExportData } from './import/crypwt';
import {
  normalizePayload,
  normalizeTags,
  secretPayloadSchema,
  validatePayload,
  type SecretPayload,
} from './secret-types';
import { MAX_ATTACHMENT_BYTES, type CreateShareRequest, type OrgTemplate } from './schemas';
import { sealBundle, sealShare, type SharedSecret } from './share';
import type {
  Account,
  AttachmentInfo,
  KeyRequest,
  Project,
  SecretMeta,
  SecretWithValue,
} from './types';

/** The project a personal vault starts with. */
export const PERSONAL_PROJECT_NAME = 'Vault';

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

/** An attachment's decrypted name and type, without its bytes. */
export interface DecryptedAttachment {
  id: string;
  secretId: string;
  name: string;
  type: string;
  size: number;
  createdByEmail: string | null;
  createdAt: string;
}

export interface AttachmentFile {
  name: string;
  type: string;
  bytes: Uint8Array;
}

export interface ImportResult {
  created: number;
  /** Items that were not created, or created without some of their files. */
  skipped: { label: string; reason: string }[];
}

export interface SecretWriteOptions {
  /** The org's templates, so a `tpl:` secret's required fields are checked before saving. */
  templates?: readonly OrgTemplate[];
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
/** One thing to put in a share link: a whole secret, or only some keys of an env secret. */
export interface ShareSelection {
  secretId: string;
  keys?: string[];
}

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

  /**
   * Gives the personal vault org its first project. The server creates the org at signup
   * (or on first listing for older accounts) but cannot make a project key, so a client does.
   * Returns null when there is no personal org or it already has a project.
   */
  async ensurePersonalProject(): Promise<Project | null> {
    const { orgs } = await this.api.orgs.list();
    const personal = orgs.find((org) => org.personal && org.role === 'owner');
    if (!personal || personal.projectCount > 0) return null;
    return this.createProject(personal.id, PERSONAL_PROJECT_NAME);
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
    options: SecretWriteOptions = {},
  ): Promise<SecretMeta> {
    const payload = prepare(input.type, input.payload, options.templates);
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
    options: SecretWriteOptions = {},
  ): Promise<SecretMeta> {
    let value;
    if (changes.payload) {
      const payload = prepare(secret.type, changes.payload, options.templates);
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

  /**
   * Creates a passcode-protected one-time link to several items. Each item is a whole
   * secret, or for env secrets just the chosen keys. Values are read and sealed here; the
   * server stores only ciphertext and a hash of the passcode verifier.
   */
  async shareBundle(
    project: Project,
    selection: ShareSelection[],
    passcode: string,
    expiresInHours: CreateShareRequest['expiresInHours'],
  ): Promise<{ link: string; expiresAt: string; items: string[] }> {
    if (selection.length === 0) throw new Error('nothing chosen to share');
    const items: SharedSecret[] = [];
    const names: string[] = [];
    for (const pick of selection) {
      const secret = await this.readSecret(project, pick.secretId);
      if (pick.keys) {
        const fields: Record<string, string> = {};
        for (const key of pick.keys) {
          const value = secret.payload.fields[key];
          if (value === undefined) throw new Error(`"${key}" is not in ${secret.label}`);
          fields[key] = value;
          names.push(key);
        }
        items.push({ label: secret.label, type: secret.type, payload: { fields } });
      } else {
        items.push({ label: secret.label, type: secret.type, payload: secret.payload });
        names.push(secret.label);
      }
    }
    const sealed = await sealBundle({ v: 2, project: project.name, items }, passcode);
    const created = await this.api.shares.create(project.id, {
      id: sealed.id,
      secretIds: [...new Set(selection.map((s) => s.secretId))],
      ciphertext: sealed.ciphertext,
      verifierHash: sealed.verifierHash,
      expiresInHours,
    });
    return {
      link: `${created.url}#${sealed.key}`,
      expiresAt: created.info.expiresAt,
      items: names,
    };
  }

  private attachmentKey(project: Project, attachment: AttachmentInfo): Uint8Array {
    if (attachment.keyVersion !== project.keyVersion) {
      throw new Error('project key changed, reload the project and retry');
    }
    return unwrapAttachmentKey(
      this.projectKey(project),
      { projectId: project.id, attachmentId: attachment.id, keyVersion: attachment.keyVersion },
      attachment.wrappedKey,
    );
  }

  private describeAttachment(project: Project, attachment: AttachmentInfo): DecryptedAttachment {
    const dataKey = this.attachmentKey(project, attachment);
    const at = {
      projectId: project.id,
      secretId: attachment.secretId,
      attachmentId: attachment.id,
    };
    const meta = decryptAttachmentMeta(dataKey, at, attachment.meta);
    wipe(dataKey);
    return {
      id: attachment.id,
      secretId: attachment.secretId,
      name: meta.name,
      type: meta.type,
      size: attachment.size,
      createdByEmail: attachment.createdByEmail,
      createdAt: attachment.createdAt,
    };
  }

  /**
   * Encrypts a file under a fresh data key and attaches it to a secret. The server gets
   * the ciphertext, the encrypted name and type, and the data key wrapped under the project key.
   */
  async addAttachment(
    project: Project,
    secretId: string,
    file: AttachmentFile,
  ): Promise<DecryptedAttachment> {
    if (file.bytes.length > MAX_ATTACHMENT_BYTES) {
      throw new Error(`files can be at most ${MAX_ATTACHMENT_BYTES / 1024 / 1024} MiB`);
    }
    const id = crypto.randomUUID();
    const at = { projectId: project.id, secretId, attachmentId: id };
    const dataKey = newAttachmentKey();
    const info = await this.api.attachments.add(project.id, secretId, {
      id,
      keyVersion: project.keyVersion,
      wrappedKey: wrapAttachmentKey(
        this.projectKey(project),
        { projectId: project.id, attachmentId: id, keyVersion: project.keyVersion },
        dataKey,
      ),
      meta: encryptAttachmentMeta(dataKey, at, { name: file.name, type: file.type }),
      ciphertext: encryptAttachment(dataKey, at, file.bytes),
      size: file.bytes.length,
    });
    wipe(dataKey);
    return {
      id,
      secretId,
      name: file.name,
      type: file.type,
      size: info.size,
      createdByEmail: info.createdByEmail,
      createdAt: info.createdAt,
    };
  }

  async listAttachments(project: Project, secretId: string): Promise<DecryptedAttachment[]> {
    const { attachments } = await this.api.attachments.list(project.id, secretId);
    return attachments.map((attachment) => this.describeAttachment(project, attachment));
  }

  async readAttachment(
    project: Project,
    secretId: string,
    attachmentId: string,
  ): Promise<AttachmentFile> {
    const attachment = await this.api.attachments.get(project.id, secretId, attachmentId);
    const dataKey = this.attachmentKey(project, attachment);
    const at = { projectId: project.id, secretId: attachment.secretId, attachmentId };
    try {
      const meta = decryptAttachmentMeta(dataKey, at, attachment.meta);
      return { ...meta, bytes: decryptAttachment(dataKey, at, attachment.ciphertext) };
    } finally {
      wipe(dataKey);
    }
  }

  async removeAttachment(project: Project, secretId: string, attachmentId: string): Promise<void> {
    await this.api.attachments.remove(project.id, secretId, attachmentId);
  }

  /**
   * Creates parsed items one by one through the normal encrypted path. Labels are made
   * unique against the project and each other first; an item the server or validation
   * refuses is reported in `skipped` and the rest carry on.
   */
  async importItems(
    project: Project,
    items: ImportItem[],
    onProgress?: (done: number, total: number) => void,
  ): Promise<ImportResult> {
    const { secrets } = await this.api.secrets.list(project.id);
    const prepared = prepareItems(
      items,
      secrets.map((s) => s.label),
    );
    const result: ImportResult = { created: 0, skipped: [] };
    const reason = (error: unknown) => (error instanceof Error ? error.message : String(error));
    for (const [index, item] of prepared.entries()) {
      let created: SecretMeta | undefined;
      try {
        created = await this.createSecret(project, item);
        result.created += 1;
      } catch (error) {
        result.skipped.push({ label: item.label, reason: reason(error) });
      }
      for (const file of created ? (item.attachments ?? []) : []) {
        try {
          await this.addAttachment(project, created!.id, file);
        } catch (error) {
          result.skipped.push({
            label: item.label,
            reason: `file "${file.name}" not attached: ${reason(error)}`,
          });
        }
      }
      onProgress?.(index + 1, prepared.length);
    }
    return result;
  }

  /**
   * Decrypts whole projects, attachments included, into the plain export structure.
   * Callers seal it with an export password (see sealExport) before it leaves memory.
   */
  async exportProjects(
    projects: Project[],
    onProgress?: (done: number, total: number) => void,
  ): Promise<ExportData> {
    const data: ExportData = {
      format: 'crypwt-export',
      version: 1,
      exportedAt: new Date().toISOString(),
      projects: [],
    };
    for (const [index, project] of projects.entries()) {
      const secrets = [];
      for (const secret of await this.readAll(project)) {
        const attachments = [];
        if (secret.attachmentCount !== 0) {
          for (const info of await this.listAttachments(project, secret.id)) {
            const file = await this.readAttachment(project, secret.id, info.id);
            attachments.push({ name: file.name, type: file.type, data: toBase64(file.bytes) });
          }
        }
        secrets.push({
          label: secret.label,
          type: secret.type,
          payload: secret.payload,
          attachments,
        });
      }
      data.projects.push({ name: project.name, description: project.description, secrets });
      onProgress?.(index + 1, projects.length);
    }
    return data;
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
      // The org's policy can demand a person's approval even if this account does not.
      const needsConfirmation =
        request.confirmRequired === true ||
        (request.grantedVia === 'mcp' && this.account.confirmAgentShares);
      if (needsConfirmation) {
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
   * re-encrypted, attachment data keys are re-wrapped (their bytes stay as they are) and
   * the new key is wrapped for the remaining members, atomically.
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
      attachments: material.attachments.map((attachment) => {
        const dataKey = unwrapAttachmentKey(
          oldKey,
          { projectId: project.id, attachmentId: attachment.id, keyVersion: project.keyVersion },
          attachment.wrappedKey,
        );
        const wrappedKey = wrapAttachmentKey(
          newKey,
          { projectId: project.id, attachmentId: attachment.id, keyVersion },
          dataKey,
        );
        wipe(dataKey);
        return { id: attachment.id, wrappedKey };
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

function prepare(
  type: string,
  input: SecretPayload,
  templates?: readonly OrgTemplate[],
): SecretPayload {
  // Tags are cleaned before parsing, so a stray blank or duplicate chip is dropped, not rejected.
  const cleaned = { ...input, tags: normalizeTags(input.tags) };
  const payload = normalizePayload(type, secretPayloadSchema.parse(cleaned), templates);
  const problem = validatePayload(type, payload, templates);
  if (problem) throw new Error(problem);
  return payload;
}
