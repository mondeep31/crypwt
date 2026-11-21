# crypwt guide

A reference for everything crypwt does: the organization and project model, the dashboard, the CLI and the MCP endpoint for agents. For install and operations see the [README](../README.md).

- [Concepts](#concepts)
- [Roles and permissions](#roles-and-permissions)
- [Dashboard](#dashboard)
- [Secret types](#secret-types)
- [SSH keys](#ssh-keys)
- [Passkeys](#passkeys)
- [Sharing and key handover](#sharing-and-key-handover)
- [One-time share links](#one-time-share-links)
- [Removing people and key rotation](#removing-people-and-key-rotation)
- [Instance administration](#instance-administration)
- [CLI](#cli)
- [MCP for agents](#mcp-for-agents)
- [Audit log](#audit-log)
- [Upgrading from a version without organizations](#upgrading-from-a-version-without-organizations)

## Concepts

```
instance
└── organization          owners and members
    └── project           owners, editors, viewers · one encryption key
        └── secret        login, env, ssh_key, totp, api_key, note, custom · versioned
```

- **Organization**: the top level. Every project belongs to exactly one organization. Anyone with an account can create one and becomes its owner.
- **Project**: holds secrets and has its own members. Each project has a random key; every secret is encrypted with it on your device. The key is sealed separately to each project member's public key.
- **Secret**: a labelled, typed set of fields. Saving a change creates a new version, and old versions are kept.

The server stores organization and project names, secret labels and types, membership and the audit log. It never sees a secret value or any key that decrypts one.

## Roles and permissions

### Organization roles

| Action                                              |           Org owner           |        Org member        |
| --------------------------------------------------- | :---------------------------: | :----------------------: |
| See the organization and its member list            |               ✓               |            ✓             |
| Create a project (and become its owner)             |               ✓               |            ✓             |
| See **every** project in the org                    |               ✓               |         only own         |
| Rename / delete **any** project in the org          |               ✓               |                          |
| Add or remove members of **any** project in the org |               ✓               |                          |
| Read the audit log                                  |               ✓               |                          |
| Add, remove and change org members                  |               ✓               |                          |
| Rename / delete the org (must have no projects)     |               ✓               |                          |
| **Read secrets** of a project                       | only if also a project member | only if a project member |

Org owners manage projects but **cannot decrypt** one unless they are also a member of it. A project's key is only ever sealed to its own members. In the dashboard such projects show as **manage only**; in the API and MCP they are listed with `access: "org_owner"` and `role: null`.

### Project roles

| Action                                  | Owner | Editor | Viewer |
| --------------------------------------- | :---: | :----: | :----: |
| Read secrets and history                |   ✓   |   ✓    |   ✓    |
| Create, edit, rename and delete secrets |   ✓   |   ✓    |        |
| Add, remove members and change roles    |   ✓   |        |        |
| Rename and delete the project           |   ✓   |        |        |
| Hand the key to new members, rotate key |   ✓   |        |        |

- A project can have several owners and must always keep at least one **who holds its key**. An owner still waiting for the key does not count, because only a keyed owner can hand the key over or replace it. The last keyed owner can be neither removed nor demoted.
- The same rule holds for organizations: there is always at least one org owner.
- Anyone can leave a project or org, except its last owner. The dashboard disables **Leave** for them and says what to do instead: make someone else owner (and, for a project, wait until they hold the key), or delete the project or the org.

## Dashboard

The dashboard is organised around a sidebar:

- **Org switcher** (top): every org you belong to, plus _New organization_. The last org you used opens next time.
- **Projects / Members / Audit log / Organization settings**: pages for the current org. The audit log is shown to org owners.
- **Project list**: every project you can see in this org. A crossed-eye icon marks a project you manage as org owner but cannot read. A yellow dot means your access is waiting for the key.
- **Account** (bottom): account settings (password, recovery key, passkeys, two-factor, MCP tokens, sessions), _Lock_ and _Log out_.

On narrow screens the sidebar becomes a drawer behind the menu button.

### Project page

| Tab      | Who sees it                 | What it does                                                             |
| -------- | --------------------------- | ------------------------------------------------------------------------ |
| Secrets  | project members             | Search, add, view, edit, delete secrets; live MFA codes; SSH key details |
| Members  | project members, org owners | Share by email, change roles inline, remove, cancel invites              |
| Settings | project owners, org owners  | Rename, description, delete (type the name to confirm)                   |

Destructive actions (removing people, deleting secrets, projects or orgs) always ask in a dialog first. Deleting a project or org requires typing its name.

Entering your master password unlocks the vault for 10 minutes, including across page reloads and new tabs. The window is kept on the server, in Redis: the browser stores only an encrypted copy of your key, and the server erases the key that opens it when the 10 minutes are up, when you lock the vault, or when you log out. After that, unlock with your master password again.

## Secret types

| Type      | Fields                                       | Notes                                |
| --------- | -------------------------------------------- | ------------------------------------ |
| `login`   | username, **password**, url                  | Password generator in the editor     |
| `env`     | any `KEY=value` pairs                        | Edit as a `.env` file                |
| `ssh_key` | **private_key**, public_key, passphrase      | Validated on save, see below         |
| `totp`    | **seed** (base32 secret or `otpauth://` URI) | Live 6-digit code in the dashboard   |
| `api_key` | **key**, url                                 |                                      |
| `note`    | **content**                                  |                                      |
| `custom`  | any fields                                   | Any unknown type id behaves the same |

Bold fields are required.

## SSH keys

Private keys are checked on your device before they are encrypted, in both the dashboard and the CLI.

**Accepted formats**

| Format             | Header                                  | Algorithms                           |
| ------------------ | --------------------------------------- | ------------------------------------ |
| OpenSSH            | `-----BEGIN OPENSSH PRIVATE KEY-----`   | Ed25519, RSA, ECDSA, `sk-` keys, DSA |
| PKCS#8             | `-----BEGIN PRIVATE KEY-----`           | Ed25519, RSA, ECDSA P-256/384/521    |
| PKCS#8 (encrypted) | `-----BEGIN ENCRYPTED PRIVATE KEY-----` | any                                  |
| PKCS#1             | `-----BEGIN RSA PRIVATE KEY-----`       | RSA                                  |
| SEC1               | `-----BEGIN EC PRIVATE KEY-----`        | ECDSA, named or explicit curve       |

**Rejected, each with its own message**: a public key pasted in the private key field, a PuTTY `.ppk` file (export it with puttygen first), a missing or mismatched `END` line, an invalid base64 body, a truncated key, an unsupported key type. A public key in the _Public key_ field must be a valid `type base64 [comment]` line whose type matches its contents.

**Normalisation**: Windows line endings are converted and the key is stored with exactly one trailing newline. OpenSSH refuses keys without one.

**Shown after saving**:

- the algorithm and size, e.g. `ED25519`, `RSA 4096`, `ECDSA P-256`;
- the `SHA256:` fingerprint, identical to `ssh-keygen -lf`. It is available for every OpenSSH key, including passphrase-protected ones, and for unencrypted PEM keys;
- whether the key is passphrase-protected, with a warning if it is and no passphrase is stored;
- the public key in `authorized_keys` form when none was stored. The editor offers to fill it in.

Fingerprints are computed in your browser or CLI from the decrypted key. The server never sees them.

## Passkeys

A passkey (Touch ID or Face ID through iCloud Keychain, Windows Hello, Google Password Manager, or a hardware security key) can stand in for the master password in the dashboard. Each time, you choose: use the passkey or type the password. The password always keeps working, and the CLI uses only the password.

- **Add one** in _Account settings → Passkeys_. You confirm with your master password, then with the device. Up to 20 per account.
- **Log in** with _Log in with a passkey_; no email is needed. **Unlock** a locked session with _Unlock with a passkey_.
- A passkey proves both the device and the person (fingerprint, face or PIN), so logging in with one does not ask for the two-factor code.
- Passkeys belong to the dashboard's domain. Each crypwt instance needs its own.

How it unlocks without the password: passkeys support an extension called PRF. When the passkey is used, the authenticator also returns a secret derived from a key that never leaves it. The browser turns that secret into a key that wraps a copy of your account key, and the server stores only the wrapped copy. The server never sees the secret, so it still cannot decrypt anything. Changing the master password does not affect passkeys, because the account key stays the same. Removing a passkey deletes its copy.

A passkey whose provider lacks PRF can sign in but could not unlock the vault, so the dashboard refuses to add it. Recent Safari and Chrome with iCloud Keychain, Chrome with Google Password Manager, and FIDO2 security keys support PRF. Support elsewhere varies.

Audit actions: `passkey.add`, `passkey.remove`, and `account.login` with the passkey's name as target.

## Sharing and key handover

1. A project owner or an org owner shares the project with an email address and a role.
2. **Existing account**: the person becomes a member at once with status _awaiting key_. They also join the org as a member if they were not in it.
3. **No account yet**: an invite is created and emailed if SMTP is configured; otherwise the link is shown to pass on. It expires in 14 days. Registering with it creates the membership.
4. The server cannot produce the recipient's copy of the project key. The next time a **project owner** uses the dashboard or CLI, their client seals the key to the recipient's public key. If the person sharing is a project owner, that happens immediately.

Org invites work the same way: an org owner adds an email as `owner` or `member`, and an unknown address gets an invite link.

**Agent shares**: shares made through MCP are recorded like any other. With _Ask me before an agent share takes effect_ turned on (Settings, or `crypwt token agent-shares confirm`), each one waits in a banner for you to approve or decline.

**Verifying keys**: the server distributes public keys. For sensitive projects compare the key fingerprint shown in Members, Settings or `crypwt whoami` with the person out of band.

## One-time share links

Send a secret to someone outside crypwt, for example a contractor or a vendor. The recipient does not need an account.

- Open a secret and choose **Share link**, or run `crypwt secret share <label> --expires 1d`. A link expires after 1 hour, 1 day or 7 days.
- The link reveals the secret **once**. The recipient's page has a **Reveal** button, so link previews in chat apps cannot use the link up. After that, or after expiry, the link only says it no longer works.
- The link holds a copy of the version you shared; later edits do not change it.
- Your browser encrypts the copy with a fresh random key. That key is the part of the link after `#`, which browsers never send to a server, so crypwt stores only ciphertext it cannot open.
- Anyone who can read the secret can share it, viewers included; they could copy it out anyway. Every link is in the audit log: `share.create`, `share.revoke`, and `share.open`, which is recorded as _someone with the link_.
- Your unopened links are listed in _Account settings → Shared links_, where you can revoke them. A link also stops working when its secret or project is deleted, or when you leave or are removed from the project. You can have up to 50 active links.
- If you did not open a link you were sent and it says it was already used, someone else opened it: tell the sender so they can change the secret.

## Removing people and key rotation

- Removing someone from a project, or someone leaving, flags the project. The next project owner client replaces the project key and re-encrypts every stored version, all in one transaction.
- Removing someone from an **organization** also removes them from every project in it, and flags each project they held a key for. It is refused while they are the only keyed owner of a project there; make someone else owner first, or delete that project.
- Rotation stops a removed member from decrypting anything new. They may have kept what they saw, so change any secret they had access to.

## Instance administration

The first account created on an instance is its **instance admin**. Admins manage accounts; like org owners, they cannot read anyone's secrets.

The **Instance admin** page in the dashboard sidebar, or `crypwt admin`, lists every account. Each entry shows its organizations and projects, when it was last active, and whether it has two-factor or a passkey. From there an admin can:

- **Invite** an address to register. Sharing a project or organization with a new address also invites it.
- **Disable** an account. Its sessions end at once, it cannot sign in or use the recovery key, and its MCP tokens are refused. Memberships are kept, so **Enable** restores everything. Admins cannot disable themselves.
- **Delete** an account. The person is removed from every organization and project:
  - Projects they held the key of are flagged for a new key, as in [Removing people](#removing-people-and-key-rotation).
  - Projects and organizations that **only they** belong to are deleted with the account. Nobody else could ever decrypt those projects.
  - Deletion is refused while they are the only keyed owner of a project, or the only owner of an organization, that other people still use. Make someone else owner there first.
  - The instance must keep at least one admin.

People can delete their own account in _Account settings → Delete account_, or with `crypwt delete-account`. Both ask for the master password, and the same rules apply.

A deleted person's past entries in the audit log keep their email address.

Audit actions: `admin.user_disable`, `admin.user_enable`, `admin.user_delete`, `account.delete` and `instance.invite`. Deletions are also written to the log of every organization the person belonged to.

## CLI

```sh
crypwt register --url https://vault.example.com/api
crypwt login

# organizations
crypwt org create acme            # create and select
crypwt org list
crypwt org use acme
crypwt org members
crypwt org add dev@example.com --role member   # or --role owner
crypwt org role dev@example.com owner
crypwt org remove dev@example.com
crypwt org audit                  # owners only; --user dev@example.com to narrow
crypwt org rename "Acme Inc"
crypwt org delete acme            # only when it has no projects

# projects (in the selected org; --org overrides)
crypwt project create backend
crypwt project list               # --all for every org
crypwt project use backend
crypwt project delete backend
crypwt members
crypwt share dev@example.com --role editor     # owner | editor | viewer
crypwt unshare dev@example.com
crypwt audit                      # the selected project's events (org owners only)

# secrets
crypwt secret set db-root
crypwt secret get db-root -f password
crypwt secret share db-root --expires 1h          # one-time link; 1h | 1d | 7d
crypwt env push .env && crypwt run -- npm start
crypwt ssh add deploy ~/.ssh/id_ed25519        # validates, prints type and fingerprint
crypwt ssh get deploy -o ./deploy_key
crypwt totp add github && crypwt totp code github

# agents
crypwt token create my-agent

# account
crypwt delete-account

# instance admin
crypwt invite dev@example.com
crypwt admin users
crypwt admin disable dev@example.com   # or: enable
crypwt admin delete dev@example.com
```

`CRYPWT_ORG` and `CRYPWT_PROJECT` select an org or project for one command. `-p <project>` does the same for project commands. `crypwt --help` lists everything.

## MCP for agents

The API serves a stateless MCP endpoint at `/api/mcp`. Create a token in **Account settings > Agents** or with `crypwt token create <name>`, then:

```sh
claude mcp add --transport http crypwt https://vault.example.com/api/mcp \
  --header "Authorization: Bearer cwt_..."
```

A token opens the MCP endpoint and nothing else. No REST route accepts it, and **no tool returns a secret value or ciphertext**. Tools act with the permissions of the token's owner.

| Tool                  | Arguments                                                                | Returns / does                                                                                          |
| --------------------- | ------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------- |
| `list_orgs`           | none                                                                     | Orgs you belong to: `id`, `name`, `role`, `projects`, `members`                                         |
| `list_projects`       | `org?`                                                                   | Projects you can see: `org`, `name`, `access` (`member` or `org_owner`), `role`, `accessStatus`, counts |
| `list_secrets`        | `project`, `org?`                                                        | Labels, types, versions, update times. Project members only.                                            |
| `list_members`        | `project`, `org?`                                                        | Members with role and key status, plus pending invites                                                  |
| `share_project`       | `project`, `email`, `role` (`viewer` default, `editor`, `owner`), `org?` | Grants access, or creates an invite. Needs project owner or org owner.                                  |
| `revoke_access`       | `project`, `email`, `org?`                                               | Removes a member, or cancels their invite                                                               |
| `list_pending_shares` | none                                                                     | Grants waiting for a key handover in projects you own                                                   |

`project` and `org` accept a name or id; names are case-insensitive. When a project name exists in several orgs, pass `org` or use the id.

The server instructions tell the agent to share or revoke only when you have asked it to, and to repeat the email and role back to you.

## Audit log

Every write and every secret read is recorded with actor, channel (`web`, `cli`, `mcp`), target and IP.

The log belongs to the organization and only **org owners** can read it, on the **Audit log** page of the dashboard, with `crypwt org audit`, or through `GET /v1/orgs/:orgId/audit`. Project owners who are not org owners do not see it.

- It holds org events and the events of every project in the org, newest first, loaded 100 at a time.
- Filter by **project** or by **person**. Click a project or person in a row to filter by them. Filters are kept in the page URL, so a filtered view can be shared with other owners.
- A deleted project's events stay in the log under its name, listed under **Deleted projects** in the project filter.
- An org owner sees an **Audit log** link on each project page, which opens the log filtered to that project.

Recorded actions include `org.create`, `org.member_add`, `org.member_remove`, `org.member_role`, `org.invite`, `project.create`, `project.update`, `project.delete`, `member.share`, `member.invite`, `member.remove`, `member.role`, `member.key_handover`, `project.rotate_key`, `secret.create`, `secret.update`, `secret.rename`, `secret.read`, `secret.read_many`, `secret.delete`, and `admin.user_delete` or `account.delete` when a member's account is deleted. A deleted person's entries keep their email address.

## Upgrading from a version without organizations

Migrations run when the API starts. Migration `0001_orgs` does the following:

1. Folds the old `admin` project role into `owner`.
2. Creates a personal organization for every user who owned a project, named after their email local part, with them as org owner.
3. Moves each project into the org of its longest-standing owner.
4. Adds every other project member to that org as a member.
5. Places projects whose owners no longer exist in an **Imported** org owned by the instance admins.

No keys or ciphertext change; existing access stays exactly as it was. Rename or reorganise the generated orgs afterwards from Organization settings.
