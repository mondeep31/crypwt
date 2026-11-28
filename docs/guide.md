# crypwt guide

A reference for everything crypwt does: the organization and project model, the dashboard, the CLI and the MCP endpoint for agents. For install and operations see the [README](../README.md).

- [Concepts](#concepts)
- [Personal vault](#personal-vault)
- [Roles and permissions](#roles-and-permissions)
- [Dashboard](#dashboard)
- [Secret types](#secret-types)
- [Secret templates](#secret-templates)
- [Tags and favourites](#tags-and-favourites)
- [SSH keys](#ssh-keys)
- [Passkeys](#passkeys)
- [Sharing and key handover](#sharing-and-key-handover)
- [Attachments](#attachments)
- [One-time share links](#one-time-share-links)
- [Password health](#password-health)
- [Import and export](#import-and-export)
- [Removing people and key rotation](#removing-people-and-key-rotation)
- [Organization security policies](#organization-security-policies)
- [Instance administration](#instance-administration)
- [CLI](#cli)
- [MCP for agents](#mcp-for-agents)
- [Audit log](#audit-log)
- [Notifications and webhooks](#notifications-and-webhooks)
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

## Personal vault

Every account has a **personal vault**: an organization named _Personal_ that only you are in, with a project named _Vault_. Use it for secrets that are yours alone.

- The organization is created with your account. Accounts from before this feature get one the first time they list their organizations.
- Its project is created by your dashboard or CLI the first time you unlock, since only a client can make a project key. You can add more projects to it.
- It is listed first in the organization switcher, marked _Personal_, and as `(personal)` in `crypwt org list`.
- It cannot be shared: adding members, inviting, changing roles and sharing its projects are refused (`personal_vault`), including through MCP. It cannot be renamed or deleted either.
- [One-time share links](#one-time-share-links) still work for its secrets.
- It is deleted with your account, like any organization only you belong to.

## Roles and permissions

### Organization roles

| Action                                              |           Org owner           |        Org member        |
| --------------------------------------------------- | :---------------------------: | :----------------------: |
| See the organization                                |               ✓               |            ✓             |
| See who belongs to the org                          |               ✓               |                          |
| Create a project (and become its owner)             |               ✓               |            ✓             |
| See **every** project in the org                    |               ✓               |         only own         |
| Rename / delete **any** project in the org          |               ✓               |                          |
| Add or remove members of **any** project in the org |               ✓               |                          |
| Read the audit log                                  |               ✓               |         only own         |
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
- **Projects / Members / Audit log / Organization settings**: pages for the current org. Members is shown to org owners only; org members see their own entries in the audit log.
- **Project list**: every project you can see in this org. A crossed-eye icon marks a project you manage as org owner but cannot read. A yellow dot means your access is waiting for the key.
- **Password health** (bottom): checks every project you can read, see [Password health](#password-health).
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

| Type      | Fields                                       | Notes                                                       |
| --------- | -------------------------------------------- | ----------------------------------------------------------- |
| `login`   | username, **password**, url                  | Password generator in the editor                            |
| `env`     | any `KEY=value` pairs                        | One row per variable; paste whole `.env` files to fill them |
| `ssh_key` | **private_key**, public_key, passphrase      | Validated on save, see below                                |
| `totp`    | **seed** (base32 secret or `otpauth://` URI) | Live 6-digit code in the dashboard                          |
| `api_key` | **key**, url                                 |                                                             |
| `note`    | **content**                                  |                                                             |
| `custom`  | any fields                                   | Any unknown type id behaves the same                        |

Bold fields are required. Organizations can add their own types with [secret templates](#secret-templates).

## Secret templates

An organization can define its own secret types, for example _Database_ with host, port, user and password, so everyone stores the same fields.

- **Org owners** manage them in _Organization settings → Secret templates_: a name, an id (made from the name, fixed once saved), and up to 30 fields, each with a key, a label and whether it is **sensitive** (masked), **multiline** and **required**. Up to 50 templates per org; the personal vault can have them too.
- **Members** see the list there, and in the secret editor the org's templates follow the built-in types. A secret made from one gets the type `tpl:<id>`, and its required fields are checked on your device before it is encrypted, as for built-in types.
- **Deleting a template** leaves its secrets intact: they keep their values and show as free-form fields. Recreating a template with the same id brings the form back.
- **Visible to the server**: template names, ids, field keys and labels are stored in the clear, like secret labels and type ids, so the server can hand them to every member. Field values stay encrypted. Do not put anything secret in a template.
- Replacing the templates is recorded in the audit log as `org.templates`, with the number of templates as target.

```sh
crypwt org templates                    # TYPE NAME FIELDS
crypwt org template show database       # one template as JSON
crypwt org template set templates.json  # replace them all (owners): {"templates": [...]}
crypwt secret set prod-db -t tpl:database   # prompts for the template's fields
```

A template file looks like this:

```json
{
  "templates": [
    {
      "id": "database",
      "name": "Database",
      "fields": [
        { "key": "host", "label": "Host", "sensitive": false, "required": true },
        { "key": "password", "label": "Password", "sensitive": true, "required": true },
        { "key": "ca", "label": "CA bundle", "sensitive": false, "multiline": true }
      ]
    }
  ]
}
```

## Tags and favourites

**Tags** group secrets across types, for example `prod`, `billing` or `rotate-q3`.

- Add them in the secret editor: type a tag and press Enter or a comma; the x on a chip removes it. Tags already used in the project are suggested. Up to 20 per secret, 40 characters each.
- Tags are compared without regard to case: `Prod` and `prod` are one tag, kept with the first spelling. Blank and repeated tags are dropped.
- Tags are stored **inside the encrypted secret**, next to the fields. The server never sees them, so changing them creates a new version, and filtering by tag happens in your browser or CLI after decrypting.
- In the secrets list, tags show under each label. Pick one in the tag filter next to the search box (it is kept in the page URL as `?tag=`); the search box also matches tags.
- The editor also takes an optional **Rotate every N days**, stored encrypted with the tags.

**Favourites** are personal: the star on a row marks a secret for you only, and **Favourites** shows just the starred ones. Starred secrets are listed first. Stars are stored on the server against your account and the secret's id (labels are already visible to it); they are removed with the secret and are not recorded in the audit log.

```sh
crypwt secret set db-root --tag prod --tag db   # replaces the tags; omit --tag to keep them
crypwt secret list --tag prod                   # decrypts to filter; -T shows a TAGS column
crypwt secret star db-root                      # unstar to undo
crypwt secret list --starred
```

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

## Attachments

Keep files with a secret: a certificate bundle, a service-account JSON, a recovery PDF.

- Open a secret and use **Add file** under _Attachments_, or run `crypwt secret attach <label> <file>`. Editors and owners can add and delete files; viewers can list and download them.
- Each file is encrypted in your browser or CLI under its own random key, and so are its name and type. That file key is wrapped under the project key. The server stores only ciphertext and the wrapped key; it never sees a file's contents or name, only its size.
- A file is bound to its project, secret and id, so its ciphertext cannot be moved to another secret or swapped with another file.
- Limits: 5 MiB per file, 20 files per secret, 200 MiB of files per project.
- On key rotation only the small file keys are re-wrapped under the new project key; the files themselves are not re-encrypted. Deleting a secret deletes its files.
- Downloads are decrypted in your browser and saved directly; nothing is uploaded in the clear. The audit log records `attachment.add`, `attachment.read` and `attachment.delete` with the secret's label.

## One-time share links

Send a secret to someone outside crypwt, for example a contractor or a vendor. The recipient does not need an account.

- Open a secret and choose **Share link**, or run `crypwt secret share <label> --expires 1d`. A link expires after 1 hour, 1 day or 7 days.
- The link reveals the secret **once**. The recipient's page has a **Reveal** button, so link previews in chat apps cannot use the link up. After that, or after expiry, the link only says it no longer works.
- The link holds a copy of the version you shared; later edits do not change it.
- Your browser encrypts the copy with a fresh random key. That key is the part of the link after `#`, which browsers never send to a server, so crypwt stores only ciphertext it cannot open.
- Anyone who can read the secret can share it, viewers included; they could copy it out anyway. Every link is in the audit log: `share.create`, `share.revoke`, and `share.open`, which is recorded as _someone with the link_.
- Your unopened links are listed in _Account settings → Shared links_, where you can revoke them. A link also stops working when its secret or project is deleted, or when you leave or are removed from the project. You can have up to 50 active links.
- If you did not open a link you were sent and it says it was already used, someone else opened it: tell the sender so they can change the secret.

### Passcode links with several items

`crypwt send` (or the `create_share_link` tool of [the local MCP server](#local-mcp-server)) sends several things in one link: individual env variables, whole secrets, or a mix.

- You pick the workspace and project, then tick items in a list that shows names only: every env variable (`DB_URL  env · env`) and every other secret by label. Then pick how long an unopened link lasts (1 hour, 24 hours or 7 days) and set a passcode of at least 6 characters (`--generate-passcode` makes one up).
- The link opens **once**, and only with the passcode. Send the passcode through a different channel than the link. After the recipient opens it, the values stay on their page for **5 minutes** and are then cleared.
- The passcode is stretched with Argon2id, salted with the key in the link, and the server keeps only a hash of a value derived from it. The server cannot learn the passcode, and cannot try guesses offline because it never sees the key. Five wrong passcodes destroy the link.
- Only the env variables you tick are included, not the rest of their env set. Deleting any secret a link draws from takes the link down.
- Recipients with the CLI can use `crypwt send open <link>` instead of a browser.

## Password health

crypwt can point out secrets that need attention. Open **Password health** in the sidebar to check every project you can read, or use **Check password health** at the top of a project's secrets. Each count opens the list of secrets it applies to.

| Issue                | What is checked                                                                                                                                                                                                                                                                                   |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Breached**         | The password appears in a known data breach (only when the org turns breach checking on, see below).                                                                                                                                                                                              |
| **Weak**             | The password scores below 3 out of 4 with [zxcvbn](https://github.com/zxcvbn-ts/zxcvbn), which looks for common passwords, words, names, dates and keyboard patterns. Passwords are the `password` of a login, and sensitive fields of other types whose name contains `pass`, `pwd` or `secret`. |
| **Reused**           | Two or more secrets hold the same sensitive value (8 characters or more), in any field and across projects. Values are compared by SHA-256 hash.                                                                                                                                                  |
| **Due for rotation** | The secret has a rotation interval and has not changed for longer than that.                                                                                                                                                                                                                      |

It all runs on your device, after your client decrypts the secrets. The crypwt server never receives a password, a hash or a result.

### Breach checking

Breach checking is **off by default** in every organization. An org owner turns it on in _Organization settings → Security_ (see [Organization security policies](#organization-security-policies)); until then the health views say so and no request is made.

When it is on, the client uses the [Have I Been Pwned](https://haveibeenpwned.com/Passwords) range API, which is built so the password never leaves the device:

1. The client computes the SHA-1 hash of the password.
2. It sends only the first 5 hex characters of the hash to `https://api.pwnedpasswords.com/range/<prefix>`. Hundreds of thousands of passwords share any prefix.
3. The service answers with every hash suffix it knows under that prefix, padded with decoys so the response size gives nothing away.
4. The client looks for the rest of the hash in that list itself.

The dashboard's Content-Security-Policy allows that one host and no other. Each prefix is asked for once per check.

## Import and export

Move secrets in from another password manager, and take encrypted backups out. Everything happens on your device: the browser or CLI reads the file, decrypts it if needed and encrypts each secret before it is uploaded. The server never receives an export or an import file.

### Importing

Open a project and choose **Import** (editors and owners), or run `crypwt import <file>`. Pick the format or let crypwt detect it, check the preview, then import. Labels that already exist in the project, or repeat within the file, get " (2)", " (3)" added; nothing is overwritten. Items that cannot be stored are listed with the reason, and the rest are still imported.

| Format      | File                         | What maps to what                                                                                                                                                                                                  |
| ----------- | ---------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Bitwarden   | unencrypted `.json` export   | logins → Login (first URL); secure notes → Note; cards and identities → Custom fields; SSH keys → SSH key; folders and collections → tags. Encrypted Bitwarden exports are refused: export again as plain `.json`. |
| 1Password   | `.csv` export                | Title, Website/URL, Username, Password, Notes, Tags (header names matched loosely). Secure notes → Note.                                                                                                           |
| LastPass    | `.csv` export                | name, url, username, password, extra → notes. `http://sn` entries → Note. The folder (`grouping`, nested with `\`) becomes one tag such as `Work/Servers`.                                                         |
| KeePassXC   | `.csv` export                | Title, Username, Password, URL, Notes. The group path becomes one tag, without the top-level `Root`.                                                                                                               |
| Generic CSV | any `.csv` with a header row | label (or name, title), username, password, url, notes, tags (separated by `,` or `;`), optional type.                                                                                                             |
| crypwt      | `.cwtx` export               | everything as exported: fields, notes, tags, rotation reminders and attached files.                                                                                                                                |

- A one-time password seed (TOTP) on a login becomes a separate _MFA code_ secret named `<label> (TOTP)`.
- A login without a password, or with extra custom fields, is stored as a Custom secret so nothing is lost.
- Labels are cut to 120 characters; at most 20 tags of up to 40 characters are kept.
- Exports from other managers hold every password in plain text. Delete the file once the import is done.

### Exporting

In a project's **Settings → Export** (any member who can read it), or with `crypwt export`, choose an export password. You get a `.cwtx` file with every secret in the project, its notes and tags, and its attached files.

- The file is encrypted with XChaCha20-Poly1305 under a key derived from the export password with Argon2id (64 MiB, 3 passes) and a fresh random salt. It does not depend on your account: anyone with the file and its password can open it, on any crypwt instance.
- **The file is only as strong as its password.** Use a long, unique passphrase (at least 10 characters are required) and store it apart from the file. A wrong password is reported as such; a changed file fails the same way.
- Exporting reads every secret, so it is recorded in the audit log as `secret.read_many`, and file downloads as `attachment.read`.
- `crypwt export --format csv --unencrypted` writes a plain CSV (`label,type,username,password,url,notes,tags`) for other password managers, after a warning. That file holds every value in the clear and leaves out attachments; delete it as soon as it has been imported elsewhere.
- Import a `.cwtx` into any project with **Import**. From the CLI, a file with several projects goes into the selected project, or with `--all-projects` each exported project is recreated (or added to, if one of that name exists) in the selected organization.

## Removing people and key rotation

- Removing someone from a project, or someone leaving, flags the project. The next project owner client replaces the project key, re-encrypts every stored version and re-wraps every attachment's file key, all in one transaction.
- Removing someone from an **organization** also removes them from every project in it, and flags each project they held a key for. It is refused while they are the only keyed owner of a project there; make someone else owner first, or delete that project.
- Rotation stops a removed member from decrypting anything new. They may have kept what they saw, so change any secret they had access to.

## Organization security policies

Org owners set rules for everyone in the organization in _Organization settings → Security_, or with `crypwt org policy`. Members see the same settings read-only. Every change is recorded in the audit log as `org.policy`, with a short summary such as `require2fa=on, domains=example.com`.

| Setting                   | Default | Effect                                                                                                                                                           |
| ------------------------- | ------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Require two-factor**    | off     | Members need an authenticator app (TOTP) or at least one passkey to open anything in the org.                                                                    |
| **Allowed email domains** | any     | Only addresses at these domains can be added to the org, shared a project with, or invited. People already in are not affected.                                  |
| **One-time share links**  | on      | When off, nobody can create a [one-time share link](#one-time-share-links) for a secret in the org. Existing links keep working until they expire or are used.   |
| **Agent shares**          | allow   | `allow`: agents may share projects through MCP. `confirm`: a person must approve each agent share before the key is handed over. `off`: `share_project` refuses. |
| **Breach check**          | off     | Lets the apps check passwords against known breaches. Only a short hash prefix leaves the device.                                                                |

How two-factor is enforced:

- Without a second factor, everything that reads or manages the org or its projects is refused with `mfa_required`. The dashboard shows a notice linking to account settings.
- The org still appears in your list and can be opened, so you can see why you are blocked. You can also leave it.
- Owners are bound by the rule too, with one exception: an owner can always change the policy. That way a lone owner who switched it on without a second factor can switch it off again.

With agent shares set to `confirm`, the approval is required whatever the owner's own _Ask me before an agent share takes effect_ setting is. The dashboard shows the share in its approval banner, and the CLI asks when it next syncs.

```sh
crypwt org policy                                  # show the policy
crypwt org policy --require-2fa on --domains example.com,example.org
crypwt org policy --share-links off --agent-shares confirm --breach-check on
crypwt org policy --domains none                   # allow any address again
```

The API is `PATCH /v1/orgs/:orgId` with `{ "policy": { ... } }`. Only the settings sent are changed.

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

Install from your server, then log in by approving in the browser:

```sh
curl -fsSL https://vault.example.com/install.sh | sh
crypwt login
```

### Logging in

`crypwt login` prints a link and a code such as `BCDF-2345`, and opens the link in your browser. On that page, log in or unlock if asked, check that the code matches your terminal, and choose **Approve**.

How the key gets to the CLI:

1. The CLI makes a one-time key pair and sends only the public key to the server.
2. Your unlocked dashboard encrypts the account key to that public key.
3. The server creates a CLI session and encrypts its token to the same public key.
4. The CLI picks both up and decrypts them.

The server only ever holds ciphertext. A request waits for 10 minutes, is answered once, and then is deleted. Approvals are recorded in the audit log as `account.login` with the device name.

Approve only a request you just started yourself. Anyone who gets you to approve their code gets your vault key.

- `--no-browser` prints the link without opening a browser, for SSH sessions. Open it on any device where you're signed in to the dashboard.
- `--password`, or `--email`, logs in with the master password instead. `CRYPWT_PASSWORD` does the same for scripts.

After login, the key is sealed behind Touch ID where the Mac has one; see [Unlocking and agents on your machine](#unlocking-and-agents-on-your-machine).

```sh
crypwt register --url https://vault.example.com/api
crypwt login
crypwt update                                  # newest CLI from the server; --check to only look

# organizations
crypwt org create acme            # create and select
crypwt org list
crypwt org use acme
crypwt org members
crypwt org add dev@example.com --role member   # or --role owner
crypwt org role dev@example.com owner
crypwt org remove dev@example.com
crypwt org audit                  # owners only; --user dev@example.com to narrow
crypwt org policy                 # security policy; owners change it with --require-2fa on etc.
crypwt org rename "Acme Inc"
crypwt org templates              # secret templates; owners replace them: org template set file.json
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
crypwt watch                      # email me when others change the project; unwatch to stop

# webhooks (org owners; -o <org> on `org` overrides the selected org)
crypwt org webhook add https://hooks.example.com/crypwt --events secret,member
crypwt org webhook list
crypwt org webhook test 3f2a9c1e  # id or its first characters
crypwt org webhook disable 3f2a9c1e  # or: enable (checks the address again)
crypwt org webhook rotate 3f2a9c1e   # new signing secret, printed once
crypwt org webhook rm 3f2a9c1e

# secrets
crypwt secret set db-root
crypwt secret get db-root -f password
crypwt secret info db-root                        # type, versions, who updated it; never a value
crypwt secret set db-root --tag prod              # repeatable; replaces the secret's tags
crypwt secret list --tag prod                     # also: -T (show tags), --starred
crypwt secret star db-root                        # unstar to undo; stars are just for you
crypwt secret share db-root --expires 1h          # one-time link; 1h | 1d | 7d
crypwt secret attach tls ./ca-bundle.pem          # encrypt and attach a file (up to 5 MiB)
crypwt secret files tls                           # NAME SIZE ADDED
crypwt secret file tls ca-bundle.pem -o ./ca.pem  # decrypt; default ./<name>, --force to overwrite
crypwt secret detach tls ca-bundle.pem
crypwt env push .env && crypwt run -- npm start
crypwt ssh add deploy ~/.ssh/id_ed25519        # validates, prints type and fingerprint
crypwt ssh get deploy -o ./deploy_key
crypwt totp add github && crypwt totp code github
crypwt health                                  # weak, reused, breached, stale: LABEL ISSUE DETAIL
crypwt health --all                            # every project you can read; -p <name> for another one

# import and export (all on this machine)
crypwt import bitwarden.json --dry-run           # bitwarden | 1password | lastpass | keepassxc | csv | crypwt
crypwt import lastpass.csv --from lastpass -y
crypwt import backup.cwtx --all-projects         # recreate each exported project in the selected org
crypwt export -o backup.cwtx                     # asks for an export password twice; --all for every project
crypwt export -o plain.csv --format csv --unencrypted   # plain text, after a warning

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

`CRYPWT_ORG` and `CRYPWT_PROJECT` select an org or project for one command. `CRYPWT_EXPORT_PASSWORD` supplies the export password for unattended `import` and `export`. `-p <project>` does the same for project commands. `crypwt --help` lists everything.

### Quick add and share

```sh
crypwt add                  # pick workspace and project, then key and value (hidden); repeat with Enter
crypwt add API_TOKEN --stdin < token.txt
crypwt send                 # tick env keys and secrets, set a passcode, get a one-time link
crypwt send open <link>     # open a passcode link in the terminal
```

Both pick from lists with the arrow keys: space ticks, typing filters, ctrl+a ticks everything shown, enter confirms and esc cancels. `--org` and `-p` skip the lists. (`crypwt share <email>` is still the command that gives someone access to a project.) `add` puts the key into the project's `env` set (created when missing), or asks which env set to use when there are several, and asks before overwriting an existing key. After each one it asks _Add another variable?_ (Enter for yes), and finishes with a summary of everything saved. Typing `KEY=value` at the key prompt sets both at once.

### Updating the CLI

```sh
crypwt update           # install the newest CLI from your server
crypwt update --check   # only say whether there is one
crypwt --version
```

Versions look like `0.1.45`. The first two parts come from `apps/cli/package.json`. The last part counts the commits that changed the CLI or the code bundled into it (`apps/cli`, `packages/crypto`, `packages/shared`). Every such change gets a higher version, with no manual bumping. Changes to the dashboard or the API alone keep the CLI's version.

Each deploy builds the CLI for that server and publishes:

- `/cli/crypwt.tgz`, the package itself;
- `/cli/version.txt`, its version.

`crypwt update` compares `version.txt` with its own version and, when the server's is newer, runs `npm install -g` on the tarball. Use `--force` to reinstall anyway.

At most once a day, a command run in a terminal checks `version.txt` and prints a one-line notice on stderr when a newer CLI exists. It waits no more than 1.5 seconds and stays silent when offline. Scripts and pipes never get the notice, and `CRYPWT_NO_UPDATE_CHECK=1` turns it off.

To raise the first two parts, for example to `0.2`, change `version` in `apps/cli/package.json`. The commit count continues from where it is, so new versions still sort higher.

### Interactive shell

Run `crypwt` with no arguments in a terminal to open a shell that stays open between commands. Every command above works in it, with or without a leading `/`: `/secret get db-root` is `crypwt secret get db-root`. Nothing in it is an AI model; each line makes the same API calls the command would.

- Type `/` to list commands with their descriptions. Keep typing to narrow the list: `/sec` shows the secret commands, and `/get` also finds `secret get` and `ssh get`.
- Arrow keys move through the list, Tab completes, Enter completes or runs, Esc closes it.
- After a command, the list offers its arguments: secret labels for `/secret get`, project names for `/project use` and `-p`, org names for `/org use`, webhook ids for `/org webhook`, and the command's options after a `-`. Labels and names are fetched from the server when needed; values never are.
- The line under the input shows the account, the selected org and project, whether the vault is unlocked, and the server.
- Questions such as the master password appear in the input box; hidden answers show as dots.
- Up and down recall earlier lines when the list is closed. `/clear` clears the screen.
- Leaving the shell:
  - On an empty line, one Ctrl+C or Ctrl+D leaves.
  - With text on the line, the first Ctrl+C clears it and shows _press ctrl+c again to exit_. A second press leaves. Typing anything in between cancels that.
  - While a command runs, Ctrl+C also needs two presses.
  - While a question waits for an answer, such as the master password, Ctrl+C cancels the question.
  - `/exit` also leaves.

The shell keeps the account key for as long as it is open, so one Touch ID (or one master password) covers every command in it. `/lock` and leaving the shell forget it. `crypwt run` and reading standard input (`--stdin`, `env push -`) need the terminal, so use them outside the shell. With arguments, or when input or output is not a terminal, `crypwt` behaves as before, so scripts are unaffected.

### Unlocking and agents on your machine

Secret values can only be decrypted with your account key. The CLI never stores that key where another program can use it.

- **Mac with Touch ID.** `crypwt login` (or `crypwt unlock`) asks for the master password once. From then on, every command that needs the key shows a Touch ID sheet saying what it is about to do, such as `crypwt: show "db-root"` or `crypwt: run npm start with your env`. Your Mac password works in place of a fingerprint. What is stored in the keychain is the key sealed to a Secure Enclave key: the enclave key never leaves the chip and only works after Touch ID, so a program that reads the keychain gets nothing it can use.
- **Without Touch ID** (Linux, Windows, older Macs): the key is not stored. Each command that needs it asks for the master password, and the interactive shell asks once per session.
- **Scripts and CI**: `CRYPWT_PASSWORD` unlocks for that one process and nothing is remembered.
- `crypwt lock` forgets the key on this machine. `crypwt whoami` shows how the key is kept (`key` row).
- Keys stored in plain form by an earlier version are sealed behind Touch ID, or deleted, the first time a command needs them.
- `crypwt unlock --remember-insecurely` stores the key in plain form so nothing asks, as earlier versions did. Any program running as you can then read every secret you have access to. `crypwt unlock --secure` stops it.

What an agent on your machine (Claude Code, Codex, a script) can do without you:

- Run commands that need no key: `secret list`, `secret info`, `secret history`, `project list`, `project members`, `org members`, audit logs, sharing through MCP. With [`crypwt mcp`](#local-mcp-server), it can also list env key names and make passcode share links, after you approve each with Touch ID; it never gets a value or the passcode. These show labels, types, versions, update times and who made changes. Field names, notes, tags and values are encrypted, so it sees none of them.
- Anything that needs the key, including `crypwt run`, writing a secret, `env pull`, `export` and share links, shows a Touch ID sheet that only you can approve. With no terminal attached, the command still asks through Touch ID. It does not fail open.

Approve only sheets you started yourself. The text on the sheet comes from the program that asks, so a misleading sheet is possible. Once you approve `crypwt run`, the program it starts has the values in its environment and can print them. Don't put `CRYPWT_PASSWORD` in your shell profile: every program you start would inherit it. And this cannot protect you from a program that has replaced your installed `crypwt`.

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

### Local MCP server

`crypwt mcp` runs an MCP server on your machine over stdio. It can do what the hosted endpoint cannot, because it decrypts locally, while still never giving the agent a value:

```sh
claude mcp add crypwt-local -- crypwt mcp
```

| Tool                | Arguments                                                 | Returns / does                                                                                                                                            |
| ------------------- | --------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `list_orgs`         | none                                                      | Workspaces you belong to                                                                                                                                  |
| `list_projects`     | `org?`                                                    | Projects you can read                                                                                                                                     |
| `list_keys`         | `project`, `org?`                                         | Env variable names and secret labels, no values. Asks for Touch ID or your password, since key names are encrypted.                                       |
| `create_share_link` | `project`, `keys[]`, `expires?` (`1h`/`24h`/`7d`), `org?` | A [passcode link](#passcode-links-with-several-items). Touch ID first, then a desktop dialog where **you** set the passcode. The agent gets only the URL. |

- There is no tool that reads, adds or changes a value: adding one would mean the agent knows it.
- The passcode dialog is a macOS dialog (or `zenity` on Linux). It never falls back to the terminal, which the agent controls. Cancel refuses the share.
- Org policy applies: _Share links_ off, or _Agent shares_ off, refuse `create_share_link`.

## Audit log

Every write and every secret read is recorded with actor, channel (`web`, `cli`, `mcp`), target and IP.

The log belongs to the organization. Read it on the **Audit log** page of the dashboard, with `crypwt org audit`, or through `GET /v1/orgs/:orgId/audit`.

- **Org owners** see everything.
- **Org members**, project owners included, see only their own entries: what they did from the dashboard, the CLI, and their agents over MCP, since those act with their account. The project and person filters only offer what appears in those entries.

- It holds org events and the events of every project in the org, newest first, loaded 100 at a time.
- Filter by **project** or by **person**. Click a project or person in a row to filter by them. Filters are kept in the page URL, so a filtered view can be shared with other owners.
- A deleted project's events stay in the log under its name, listed under **Deleted projects** in the project filter.
- An org owner sees an **Audit log** link on each project page, which opens the log filtered to that project.

Recorded actions include `org.create`, `org.policy`, `org.member_add`, `org.webhook_add`, `org.webhook_remove`, `org.webhook_enable`, `org.webhook_disable`, `org.webhook_rotate`, `org.templates`, `org.member_remove`, `org.member_role`, `org.invite`, `project.create`, `project.update`, `project.delete`, `member.share`, `member.invite`, `member.remove`, `member.role`, `member.key_handover`, `project.rotate_key`, `secret.create`, `secret.update`, `secret.rename`, `secret.read`, `secret.read_many`, `secret.delete`, `attachment.add`, `attachment.read`, `attachment.delete`, and `admin.user_delete` or `account.delete` when a member's account is deleted. A deleted person's entries keep their email address.

## Notifications and webhooks

Both are driven by the audit log: when an event is recorded, the server queues the notices in the same database transaction and a background worker delivers them every 10 seconds. They carry **metadata only**, the same fields the audit log shows: action, organization and project (id and name), target (a secret label, an email, a host), who acted, channel and time. Never a value, ciphertext or key.

**Reads are not notified.** `secret.read`, `secret.read_many`, `attachment.read` and `project.rotation_read` are frequent and change nothing, so they go to neither emails nor webhooks. They stay in the audit log.

### Watching a project (email)

Any project member can watch a project: the bell on the project page, or `crypwt watch` (`crypwt unwatch` to stop). Watchers get an email when **someone else** changes a secret, attachment, member, share link or the project itself; your own actions are not emailed to you. Someone who loses access to the project stops getting emails. Watched projects are listed, with an Unwatch button, under **Account settings > Notifications**.

Emails need `SMTP_URL` on the server. Without it, queued emails are dropped.

### Org webhooks

Org owners add webhooks in **Organization settings > Webhooks** or with `crypwt org webhook add`. Each webhook subscribes to event groups, matched against the part of the action before the dot:

| Group        | Actions                                                                                         |
| ------------ | ----------------------------------------------------------------------------------------------- |
| `secret`     | `secret.create`, `secret.update`, `secret.rename`, `secret.delete`                              |
| `attachment` | attachments added or removed                                                                    |
| `member`     | `member.share`, `member.invite`, `member.remove`, `member.role`, `member.key_handover`          |
| `project`    | `project.create`, `project.update`, `project.delete`, `project.rotate_key`                      |
| `share`      | `share.create`, `share.open`, `share.revoke`                                                    |
| `org`        | `org.member_add`, `org.member_role`, `org.invite`, `org.webhook_add`, `org.webhook_remove`, ... |

An org has at most 10 webhooks. **Test** (or `crypwt org webhook test <id>`) sends a `webhook.test` event at once and shows the result. The list shows each webhook's last delivery status and error.

**Disable** (or `crypwt org webhook disable <id>`) switches a webhook off without losing it. Deliveries queued while it is off are dropped, not saved for later. **Enable** switches it back on after checking its address again, so a name that now points inside the network stays off.

Each delivery is a `POST` with a JSON body:

```json
{
  "id": "6b0f5a52-0a4e-4f43-9c39-2b8f1f3d6c11",
  "event": "secret.update",
  "org": { "id": "…", "name": "Acme" },
  "project": { "id": "…", "name": "backend" },
  "target": "db-root",
  "actor": "alice@example.com",
  "via": "cli",
  "at": "2026-11-22T10:15:00.000Z"
}
```

`project` is null for org events; `actor` is null and `via` is `link` when a one-time link is opened. Headers: `content-type: application/json`, `user-agent: crypwt-webhook`, `x-crypwt-event` (the action), `x-crypwt-delivery` (the `id`, unique per delivery, for de-duplicating retries) and `x-crypwt-signature`.

A response other than 2xx within 10 seconds is a failure. Redirects are not followed and count as failures. Failed deliveries are retried after 30 s, 2 min, 8 min, 32 min and about 2 h, then dropped.

#### Verifying the signature

`x-crypwt-signature` is `t=<unix seconds>,v1=<hex>`, where `v1` is HMAC-SHA256 over `<t>.<raw body>` keyed with the signing secret shown once when the webhook was added (use the secret string as is). Check it against the raw body before parsing, and reject old timestamps:

```js
import { createHmac, timingSafeEqual } from 'node:crypto';

export function verifyCrypwt(rawBody, header, secret, toleranceSeconds = 300) {
  const parts = Object.fromEntries(header.split(',').map((p) => p.split('=')));
  const t = Number(parts.t);
  if (!t || Math.abs(Date.now() / 1000 - t) > toleranceSeconds) return false;
  const expected = createHmac('sha256', secret).update(`${t}.${rawBody}`).digest();
  const given = Buffer.from(parts.v1 ?? '', 'hex');
  return given.length === expected.length && timingSafeEqual(given, expected);
}
```

The secret is stored encrypted with `APP_ENCRYPTION_KEY`. **Rotate secret** (or `crypwt org webhook rotate <id>`) replaces it and shows the new one once. The old secret stops verifying at once, so update the receiver right after rotating; deliveries it rejects in the meantime are retried on the schedule above.

#### Allowed targets

A webhook URL must use `https` and resolve only to public addresses. Private (10/8, 172.16/12, 192.168/16, fc00::/7), loopback, link-local (including 169.254.169.254 cloud metadata), carrier-grade NAT (100.64/10), multicast and unspecified addresses are refused, so a webhook cannot be aimed at services inside the server's network. The check runs when the webhook is added, when it is enabled again, and before every delivery, because DNS answers can change. Each delivery then connects to the exact address that passed the check, so a name that answers differently a moment later (DNS rebinding) cannot redirect it. The request still carries the webhook's host name, and its TLS certificate is checked against that name.

To deliver to an internal receiver, set `WEBHOOK_ALLOW_PRIVATE=true` on the API. That lifts the address check and also allows plain `http` to `localhost`, `127.0.0.1` and `::1`.

## Upgrading from a version without organizations

Migrations run when the API starts. Migration `0001_orgs` does the following:

1. Folds the old `admin` project role into `owner`.
2. Creates a personal organization for every user who owned a project, named after their email local part, with them as org owner.
3. Moves each project into the org of its longest-standing owner.
4. Adds every other project member to that org as a member.
5. Places projects whose owners no longer exist in an **Imported** org owned by the instance admins.

No keys or ciphertext change; existing access stays exactly as it was. Rename or reorganise the generated orgs afterwards from Organization settings.
