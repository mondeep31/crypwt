# Deploying crypwt

How https://crypwt.com is run: one Linux machine running Docker Compose, nginx and a Cloudflare tunnel, deployed from GitHub Actions on a self-hosted runner. Any server can follow the same steps.

```
browser ── Cloudflare ── cloudflared (tunnel) ── nginx 127.0.0.1:80 ── web 127.0.0.1:3000 ── api, postgres, redis
```

Nothing listens on a public port. The tunnel makes an outbound connection to Cloudflare, nginx and the dashboard listen on localhost only, and Postgres and Redis are reachable only inside the Compose network.

## 1. Settings on the server

Keep the settings outside the checkout, in a directory only the deploy user can read, for example `/opt/crypwt`:

`/opt/crypwt/.env`

```sh
WEB_ORIGIN=https://vault.example.com
APP_ENCRYPTION_KEY=...        # openssl rand -base64 32; back it up
POSTGRES_PASSWORD=...         # openssl rand -hex 24
ALLOW_OPEN_SIGNUP=false
TRUST_PROXY=2                 # nginx (sets the client IP from Cloudflare) and the dashboard
WEBHOOK_ALLOW_PRIVATE=false
# SMTP_URL=smtps://user:pass@smtp.example.com:465
# MAIL_FROM=crypwt <vault@example.com>
```

`/opt/crypwt/compose.override.yml` keeps everything off the network except the dashboard on localhost:

```yaml
services:
  db:
    ports: !reset []
  redis:
    ports: !reset []
  web:
    ports: !override
      - '127.0.0.1:3000:3000'
```

Start it from a checkout:

```sh
docker compose -p crypwt --env-file /opt/crypwt/.env \
  -f docker-compose.yml -f /opt/crypwt/compose.override.yml up -d --build --wait
```

Use the same `-p crypwt` project name every time, so the database volume (`crypwt_db-data`) is reused.

`WEB_ORIGIN` is also baked into the CLI the dashboard serves at `/install.sh`, so changing it needs a rebuild.

## 2. nginx

`/etc/nginx/sites-available/crypwt`, linked into `sites-enabled` (remove the `default` site):

```nginx
server {
    listen 127.0.0.1:80;
    server_name vault.example.com;
    client_max_body_size 12m;   # attachments are up to 5 MiB before encryption

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        # Only cloudflared reaches this listener, so Cloudflare's view of the client is trusted.
        proxy_set_header X-Forwarded-For $http_cf_connecting_ip;
        proxy_set_header X-Real-IP $http_cf_connecting_ip;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-Host $host;
        proxy_buffering off;        # MCP responses may stream
        proxy_read_timeout 120s;
    }
}
```

After `sudo nginx -t`, restart nginx rather than reloading it, so it gives up the default site's `0.0.0.0:80`.

Without Cloudflare in front, put a TLS-terminating proxy here instead. Set `X-Forwarded-For` to `$proxy_add_x_forwarded_for` and keep `TRUST_PROXY=2`.

## 3. Cloudflare tunnel

On the server, with the domain's DNS on Cloudflare:

```sh
cloudflared tunnel login                     # opens a link: pick the zone and authorise
cloudflared tunnel create crypwt
cloudflared tunnel route dns crypwt vault.example.com   # --overwrite-dns replaces an existing record
```

`/etc/cloudflared/config.yml` (copy the tunnel's credentials JSON from `~/.cloudflared/` next to it):

```yaml
tunnel: <tunnel id>
credentials-file: /etc/cloudflared/<tunnel id>.json
ingress:
  - hostname: vault.example.com
    service: http://127.0.0.1:80
  - service: http_status:404
```

```sh
sudo cloudflared service install    # systemd unit `cloudflared`, starts at boot
cloudflared tunnel info crypwt      # should list connections
```

## 4. CI and deploys

`.github/workflows/ci.yml` runs on a self-hosted runner labelled `agent-comp`:

| Job      | When                                                        | What                                                                                                    |
| -------- | ----------------------------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| `check`  | pushes to `main`, pull requests, manual runs                | `npm ci`, `lint`, `typecheck`, `test`, `build` on Node 24. Tests need no database.                      |
| `deploy` | after `check` passes on `main` (push or manual run on main) | Builds the images, restarts the stack with `--wait`, checks `/api/health` through nginx, prunes images. |

- The deploy computes the CLI version from git history (`node apps/cli/scripts/version.mjs`) and passes it to the web image as `CRYPWT_VERSION`. It only succeeds once `/cli/version.txt` reports that version. A manual `docker compose build` without it falls back to the version in `apps/cli/package.json`.
- A newer push cancels a `check` run in progress. Deploys run one at a time and are never cancelled halfway.
- Pull requests from forks never run on the self-hosted runner.
- To use another runner, register it for the repository with your own label and change `runs-on` in both jobs. The runner's user needs to be in the `docker` group.

## 5. After the first deploy

- **Register your account right away.** The first account on a fresh instance becomes the instance admin without an invite. After that, registration needs an invite unless `ALLOW_OPEN_SIGNUP=true`.
- **Back up** `APP_ENCRYPTION_KEY` and the `crypwt_db-data` volume. If the key is lost, everyone who uses two-factor login has to sign in with a recovery code and set it up again.
- **Install the CLI** from the site: `curl -fsSL https://vault.example.com/install.sh | sh`, then `crypwt login`. See [Logging in](guide.md#logging-in).
