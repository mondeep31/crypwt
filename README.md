# crypwt

A self-hosted vault for passwords, API keys, environment files, SSH keys and MFA seeds, organised into organizations and projects and shared by email address.

- **Dashboard** (Next.js), **CLI** (`crypwt`) and **API** (Hono + Postgres + Redis).
- **Hosted MCP endpoint** so an agent can list what you have and share projects, without ever seeing a value.
- **End-to-end encrypted**: values are encrypted on your device. The server stores ciphertext and cannot read it.

**[Guide](docs/guide.md)**: roles and permissions, the dashboard, SSH key validation, sharing, CLI and the MCP tool reference.

**[Roadmap](docs/roadmap.md)**: what is built, known gaps, and the next steps in order.

## Organizations, projects and roles

```
organization   owner · member
└── project    owner · editor · viewer
    └── secret
```

- **Org owners** manage every project in their org: create, rename and delete projects, add and remove project members, and read the org's audit log. They **cannot read secrets** of a project unless they are also a member of it, because project keys are sealed only to project members.
- **Org members** can create projects (becoming their owner) and see the projects they are added to. They do not see who else is in the org, and the audit log shows them only their own activity, including their agents'.
- **Project owners** read, write and manage members; **editors** read and write; **viewers** read.
- Orgs always keep at least one owner, and projects at least one owner holding the key. Sharing a project with someone also adds them to its org.

See the [guide](docs/guide.md#roles-and-permissions) for the full permission table.

## Run it

Requires Docker.

```sh
cp .env.example .env
# fill in WEB_ORIGIN, APP_ENCRYPTION_KEY (openssl rand -base64 32), POSTGRES_PASSWORD (openssl rand -hex 24)
docker compose up -d --build
```

Open `WEB_ORIGIN` (default `http://localhost:3000`). The first account created becomes the instance admin; after that, registration needs an invite. Admins can disable and delete accounts from the **Instance admin** page or `crypwt admin`; see [Instance administration](docs/guide.md#instance-administration).

Only the dashboard port is published. The API is served under `/api` and the MCP endpoint at `/api/mcp`, so one origin covers everything. For anything beyond localhost, put a TLS-terminating proxy (Caddy, nginx, Traefik) in front, set `WEB_ORIGIN` to the `https://` URL and `TRUST_PROXY=2`. [Deploying crypwt](docs/deploy.md) walks through a production setup: nginx, a Cloudflare tunnel, and deploys from CI. That's how https://crypwt.com runs.

## CLI

Install it from the server you use (Node.js 22 or newer):

```sh
curl -fsSL https://crypwt.com/install.sh | sh
crypwt login
```

`crypwt update` installs a newer version from the same server, and the CLI mentions it once a day when one exists.

`crypwt login` opens the dashboard in your browser. Check that the code there matches the one in your terminal and approve. If the dashboard is locked, it asks you to unlock it first. The dashboard hands the CLI your vault key encrypted to a one-time key the CLI made, so you never type the master password in the terminal and the server only passes ciphertext along. `crypwt login --password` logs in with the master password instead, and `--no-browser` only prints the link (for SSH sessions).

A self-hosted server serves its own copy at `https://<your server>/install.sh`, set up to use that server. From a checkout: `npm ci && npm run build -w crypwt && npm link -w crypwt`, then `crypwt login --url https://vault.example.com/api`.

```sh
crypwt register --url https://vault.example.com/api   # or register in the dashboard

crypwt org create acme                        # create and select an organization
crypwt org add dev@example.com --role member
crypwt project create backend                 # in the selected org
crypwt secret set db-root                     # asks for username, password, url
crypwt secret set stripe -t api_key --stdin key < key.txt
crypwt secret get db-root -f password
crypwt env push .env                          # store a .env file
crypwt run -- npm start                       # run with it injected
crypwt ssh add deploy ~/.ssh/id_ed25519       # checks the format, prints type and fingerprint
crypwt totp add github                        # asks for the seed
crypwt totp code github
crypwt share dev@example.com --role editor    # owner | editor | viewer
crypwt unshare dev@example.com
crypwt token create my-agent                  # for MCP
crypwt admin users                            # instance admin: list, disable, enable, delete accounts
```

`crypwt --help` lists everything. The session lives in the OS keychain. The account key is stored only sealed behind Touch ID (macOS), so each command that decrypts asks for your fingerprint and other programs on the machine, agents included, cannot read values; elsewhere the master password is asked. `crypwt lock` drops the key. See [Unlocking and agents on your machine](docs/guide.md#unlocking-and-agents-on-your-machine). For unattended use set `CRYPWT_PASSWORD`, and `CRYPWT_CREDENTIAL_STORE=file` where no keychain exists.

Secret types: `login`, `env`, `ssh_key`, `totp`, `api_key`, `note`, `custom`. Any other type id is accepted as free-form fields. SSH private keys (OpenSSH, PKCS#8, PKCS#1, SEC1) are validated before they are encrypted; the dashboard and CLI show the algorithm and the same `SHA256:` fingerprint as `ssh-keygen -l`. See [SSH keys](docs/guide.md#ssh-keys).

## MCP

Create a token in Settings or with `crypwt token create <name>`, then point an MCP client at the endpoint:

```sh
claude mcp add --transport http crypwt https://vault.example.com/api/mcp \
  --header "Authorization: Bearer cwt_..."
```

Tools: `list_orgs`, `list_projects`, `list_secrets`, `list_members`, `share_project`, `revoke_access`, `list_pending_shares`. Arguments and results are in the [MCP reference](docs/guide.md#mcp-for-agents).

A token opens the MCP endpoint and nothing else; no REST route accepts it, and no MCP tool reads ciphertext. When an agent shares a project the grant is recorded at once, and the recipient can decrypt after the CLI or dashboard of a project owner is next used. Turn on "Ask me before an agent share takes effect" in Settings to approve each one by hand.

## Security model

```
master password --Argon2id (64 MiB, t=3)--> master key
    master key --HKDF--> auth key   sent to the server, stored as an Argon2id hash
    master key --HKDF--> KEK        never leaves the device
account key   random, wrapped by the KEK and separately by the recovery key
X25519 pair   private half wrapped by the account key
project key   random, sealed to each member's public key
secret        XChaCha20-Poly1305 under the project key, bound to project, secret and version
```

What the server holds: emails, organization and project names, secret labels and types, secret template names and field names, who starred which secret, membership, audit log, and ciphertext. Secret tags are encrypted with the values.
What it never holds: the master password, any key that decrypts, or a secret value.

Other properties:

- Sessions and tokens are 256-bit random values stored only as SHA-256 hashes. Dashboard sessions use an `HttpOnly`, `SameSite=Strict`, host-locked cookie plus an origin check.
- Removing a member flags the project; the next project owner client replaces the project key and re-encrypts every stored version. Still change any secret that person has seen.
- Account 2FA (TOTP) with single-use recovery codes. Each code step is accepted once.
- One-time share links: send a secret to someone without an account. The key lives only in the link's `#fragment`, so the server stores ciphertext it cannot open. See [One-time share links](docs/guide.md#one-time-share-links).
- Passkeys (Touch ID, Windows Hello, security keys) can log in and unlock the dashboard instead of the master password, through the WebAuthn PRF extension. See [Passkeys](docs/guide.md#passkeys).
- A forgotten master password can only be reset with the recovery key shown at signup. There is no server-side reset, by design.
- Strict Content-Security-Policy with per-request nonces, no CORS, no caching of responses, rate limits and lockout on authentication.

Known limits, stated plainly:

- The server distributes public keys. A compromised server could substitute one when you share. Compare the key fingerprint (Settings, `crypwt whoami`, `crypwt members`) out of band for sensitive projects.
- Labels, organization and project names are readable by the server so the hosted MCP endpoint can list them. Do not put secrets in labels.
- With `ALLOW_OPEN_SIGNUP=true` email addresses are not verified. Keep it off unless every registrant is trusted.
- The dashboard is served by the same host that stores your data, as with any web vault. The CLI does not have that dependency.
- Rate limiting is in process memory, which suits a single instance.
- This code has not had an independent security audit.

## Operations

- **Back up** the Postgres volume and `APP_ENCRYPTION_KEY`. The database alone reveals no secret values.
- `APP_ENCRYPTION_KEY` protects account 2FA seeds. If it is lost, affected users sign in with a recovery code and re-enrol.
- Optional `SMTP_URL` emails invite links; without it the person sharing is shown the link to pass on. It is also needed for email notifications to project watchers; without it they are not sent.
- Org webhooks only reach public `https` URLs. Set `WEBHOOK_ALLOW_PRIVATE=true` to allow internal targets. See [Notifications and webhooks](docs/guide.md#notifications-and-webhooks).
- The dashboard serves the CLI at `/install.sh` and `/cli/crypwt.tgz`, built for `WEB_ORIGIN`, and its version at `/cli/version.txt`. Every deploy refreshes them. `crypwt update` installs the newer CLI; see [Updating the CLI](docs/guide.md#updating-the-cli).
- Migrations run automatically when the API starts. Upgrading from a version without organizations creates a personal org for each project owner and moves their projects into it; see [the guide](docs/guide.md#upgrading-from-a-version-without-organizations).

## Development

```sh
npm ci
docker run -d --name crypwt-pg -e POSTGRES_USER=crypwt -e POSTGRES_PASSWORD=dev -e POSTGRES_DB=crypwt -p 5432:5432 postgres:17-alpine
docker run -d --name crypwt-redis -p 6379:6379 redis:7.4-alpine
cp .env.example .env    # set APP_ENCRYPTION_KEY, DATABASE_URL=postgres://crypwt:dev@localhost:5432/crypwt and REDIS_URL=redis://localhost:6379
npm run dev:api         # http://localhost:4000
npm run dev:web         # http://localhost:3000
npm test && npm run typecheck && npm run lint
```

| Path              | What                                                                |
| ----------------- | ------------------------------------------------------------------- |
| `packages/crypto` | Key hierarchy, AEAD, sealed boxes, TOTP. Shared by browser and CLI. |
| `packages/shared` | Request schemas, secret types, typed API client, vault client.      |
| `apps/api`        | REST API, MCP endpoint, migrations.                                 |
| `apps/web`        | Dashboard.                                                          |
| `apps/cli`        | `crypwt` command.                                                   |

API tests run against an in-process Postgres (PGlite), and an in-memory stand-in for Redis, so `npm test` needs neither.

CI (`.github/workflows/ci.yml`) runs lint, typecheck, tests and build on every pull request and every push to `main`, on a self-hosted runner. Pushes to `main` that pass are deployed; see [Deploying crypwt](docs/deploy.md#4-ci-and-deploys).
