# crypwt roadmap

What is built, what is left, and the order to take it in. Last updated 2026-11-22. For how the features work today, see the [guide](guide.md).

- [Where things stand](#where-things-stand)
- [Rules for new work](#rules-for-new-work)
- [Step 1: check and harden what shipped](#step-1-check-and-harden-what-shipped)
- [Step 2: close the known gaps](#step-2-close-the-known-gaps)
- [Step 3: deferred items](#step-3-deferred-items)
- [Step 4: larger features](#step-4-larger-features)
- [Suggested order](#suggested-order)

## Where things stand

Built and on `main`:

| Area           | Features                                                                                                                                                                                                                                  |
| -------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Core           | Organizations, projects, roles, end-to-end encrypted secrets with versions, key handover and rotation, SSH key validation, TOTP codes, `.env` sets and `crypwt run`, one-time share links, passkeys, account 2FA, the hosted MCP endpoint |
| Administration | Instance admin page and `crypwt admin`: list, disable, enable and delete accounts. Self-service account deletion. The audit log keeps a deleted person's email                                                                            |
| Org policy     | Require 2FA or a passkey, allowed email domains for invites, share links on or off, agent shares allowed, held for approval, or off, breach check on or off                                                                               |
| Everyday use   | Personal vault for every account, encrypted attachments, tags (encrypted) and favourites, org secret templates, password health, import from Bitwarden, 1Password, LastPass, KeePassXC and CSV, encrypted `.cwtx` export                  |
| Notifications  | Watch a project for email, signed org webhooks with a private-address guard                                                                                                                                                               |

## Rules for new work

These held for everything above and should hold for everything below.

- **The server never sees a key or a plaintext value.** Parsing, encryption, health checks and export happen in `packages/shared` and `packages/crypto`, on the device. Anything the server must read (labels, template names, stars) is documented as visible to it.
- **Keys are made on the client.** The server cannot create a project, wrap a key or re-encrypt anything. Features that need a new key (a personal vault project, a service account) need a client step.
- **Every write and every read of a value is audited** through `audit()` in `apps/api/src/lib/audit.ts`, which also feeds notifications.
- **Schema changes go in one migration per feature**, generated with `npm run db:generate` in `apps/api`.
- **Each feature ships as layered commits** (`feat(crypto)`, `feat(shared)`, `feat(api)`, `feat(cli)`, `feat(web)`, `docs:`), with tests through `createHarness()` in `apps/api/test/harness.ts`, and `npm test && npm run typecheck && npm run lint` passing before each commit.

## Step 1: check and harden what shipped

The recent features passed 224 automated tests, but the new screens and CLI commands have not been used by a person yet.

### Manual pass in a browser

Run the app locally (see the README) and go through:

- **Policies:** turn on "require 2FA" in an org, confirm a member without 2FA is blocked with a notice, then enrol and get back in. Invite an address outside the allowed domains and confirm it is refused.
- **Personal vault:** it appears first in the org switcher, has no Members tab, and cannot be shared.
- **Attachments:** upload a file, remove a member so the key rotates, then download the file and compare it with the original.
- **Notifications:** watch a project and set `SMTP_URL` to a test mailbox. Add a webhook to a local receiver with `WEBHOOK_ALLOW_PRIVATE=true`, edit a secret, then check the delivery has no value and the signature verifies (snippet in the guide).
- **Tags, favourites, templates:** tag secrets and filter by tag, star a secret, create an org template with a required field and create a secret from it.
- **Password health:** add a weak and a reused password and check both are flagged. With breach check off, confirm the browser makes no request to `api.pwnedpasswords.com`.
- **Import and export:** import a Bitwarden export, export the project to `.cwtx`, and import that file into a new project.
- **CLI:** run `crypwt org policy`, `crypwt secret attach`, `crypwt watch`, `crypwt health`, `crypwt import` and `crypwt export` against the local server.

### Build and review

- Run `next build` for the dashboard. Only the dev server and typecheck have been run since the last features landed.
- Run a security review of the new endpoints: attachments, webhooks, favourites, templates, the policy patch and the admin routes. Focus on authorization checks and the webhook address guard.

## Step 2: close the known gaps

Found while building the recent features. Each is small to medium.

### Webhooks

- **Switch off and secret rotation.** The `enabled` column exists and is honoured, but there is no endpoint or button to change it. To change a signing secret, the webhook has to be deleted and added again. Add `PATCH /v1/orgs/:id/webhooks/:wid` for `enabled`, and `POST .../:wid/rotate-secret`.
- **DNS rebinding window.** The address is checked before each delivery, but `fetch` resolves the name again, so a short gap remains. Close it by connecting to the checked IP and sending the original host name. Code: `apps/api/src/lib/webhook-target.ts`, `apps/api/src/lib/notify.ts`.

### Secrets list

- **More "read all" audit entries.** Tags are encrypted, so the secrets list decrypts every secret each time it loads. Each load writes a `secret.read_many` entry. Options: cache decrypted tags in the browser for the session, or record list decryption as a separate, quieter action. Code: `apps/web/src/components/secrets-tab.tsx`.

### Attachments

- Not included in one-time share links.
- Not available through MCP. Listing names isn't possible either, because file names are encrypted.

### Personal vault

- The Security section and the Members page (if opened by URL) still appear for the personal org. The server refuses member changes there, so this is cosmetic. Hide them in the web app.

### Templates and health

- `crypwt secret types` does not list org templates; `crypwt org templates` does.
- The public share page (`apps/web/src/app/s/[id]/page.tsx`) shows template secrets as free-form.
- Password health does not yet use template fields' "sensitive" setting. Pass them to `analyzeSecrets` through `isSensitive` (`packages/shared/src/health.ts`).

### Import and export

- The web export covers one project at a time. `crypwt export --all` covers every project.
- `crypwt import --all-projects` does not carry the project description into the projects it recreates.

## Step 3: deferred items

Both were deliberately put off. Pick them up when the trigger applies.

### Re-enable CI

**When:** before anyone else contributes, or before tagging a release.

Uncomment `.github/workflows/*` so test, typecheck, lint and the CLI build run on every push and pull request. Add `next build` for the dashboard. This is a small change and protects everything else on this list.

### Service accounts

**When:** as soon as a pipeline, deploy script or server needs to read secrets. Also when an org turns on "require 2FA" and still needs automation. Without this, people work around it with a shared account that has no 2FA.

Today automation logs in as a person with `CRYPWT_PASSWORD`. That gives the pipeline everything the person can read, logs its reads as that person, and breaks when the person is disabled.

Design:

- A service account is a `users` row with `kind = 'service'`, owned by an org, with no password. Its X25519 key pair is made on the creating owner's device. The private key is wrapped under a random 256-bit access secret.
- The token is `cwt_svc_<tokenId>.<accessSecret>`. The server stores the hash of the token id and the wrapped private key. The access secret never reaches the server, so the server still cannot decrypt.
- It is added to projects as a viewer through the normal share flow. Key handover (`Vault.fulfilKeyRequests`) and rotation treat it like any member.
- A read-only route returns ciphertext and the wrapped project key for an `svc` token. It is rate-limited and audited with `via: 'service'`.
- CLI: `crypwt service create|list|revoke|add-to <project>`. With `CRYPWT_TOKEN=cwt_svc_…`, `crypwt run`, `env pull` and `secret get` work without a login. A GitHub Action wrapper can follow.

## Step 4: larger features

Each of these is a project of its own. Rough size: S is days, M is one to two weeks, L is several weeks.

| Feature                        | Size | What it is                                                                                                                                                                                                                                                                                                                        |
| ------------------------------ | :--: | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **SSO with OIDC**              |  L   | Sign in with Entra ID, Google Workspace, Okta or Keycloak. SSO proves who you are and gives a session; the master password or a passkey still unlocks the vault, because the identity provider never holds a key. Orgs with a verified domain can require SSO. Then SAML and LDAP, and SCIM so leavers are removed automatically. |
| **Browser extension**          |  L   | Autofill, saving logins and filling TOTP codes. Reuses `packages/crypto` and `packages/shared`, unlocks with a passkey (PRF), and matches sites against `login.url`.                                                                                                                                                              |
| **Access reviews**             |  M   | Org owners start a periodic review; each project owner confirms or removes every member. Decisions go to the audit log, with a CSV export for auditors.                                                                                                                                                                           |
| **Audit log export**           |  S   | CSV download of the org audit log, and streaming to a webhook or syslog for monitoring tools. Webhooks already carry most events.                                                                                                                                                                                                 |
| **More MCP tools**             |  S   | `request_access`, `create_project`, `list_audit` for owners, rotation reminders. Still no tool that returns a value.                                                                                                                                                                                                              |
| **Run more than one instance** |  S   | Move rate limiting (`apps/api/src/lib/rate-limit.ts`) to Redis, add `/healthz` and Prometheus metrics. The outbox worker already locks rows with `skip locked`, so it is safe to run on several instances.                                                                                                                        |
| **Built-in backups**           |  S   | A scheduled `pg_dump` service in `docker-compose.yml`, encrypted with age to an operator key.                                                                                                                                                                                                                                     |
| **Short-lived secrets**        |  L   | `crypwt run` creates temporary database or cloud credentials instead of reading a stored one.                                                                                                                                                                                                                                     |
| **Independent security audit** |  M   | An outside review of the cryptography and the server. Listed in the README's known limits.                                                                                                                                                                                                                                        |

## Suggested order

1. **Step 1**: the manual pass, `next build`, and the security review of the new endpoints.
2. **Re-enable CI**, so the rest is built with automatic checks.
3. **Step 2 gaps**, starting with webhook switch-off and rotation and the DNS rebinding fix, then the audit-log noise.
4. **Service accounts**, as soon as anyone automates against crypwt.
5. **Run more than one instance** and **built-in backups**. Both are small and make self-hosting safer.
6. **SSO with OIDC**, the most common request from teams.
7. **Audit log export** and **access reviews**, for compliance.
8. **Browser extension** and **short-lived secrets**, the largest projects.
9. **Independent security audit**, before recommending crypwt for sensitive production use.
