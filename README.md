<p align="center">
  <img src="web/public/android-chrome-512.png" width="96" alt="Çopan logo">
</p>

<h1 align="center">Çopan</h1>

<p align="center">Self-hosted monitoring for a fleet of Laravel, Django and Next.js sites.</p>

Çopan ("shepherd" in Turkmen) gives you one dashboard that answers four questions across all your sites:

- **What is down?** Uptime, SSL certificates, domain expiry, silent servers.
- **What is out of date?** PHP, Node, Python, Laravel, Django, Next.js and OS versions against their end-of-life dates.
- **What is vulnerable?** Every package from every lock file, checked against [OSV.dev](https://osv.dev).
- **Where is package X?** Which sites run it, and in which version.

Problems become alerts: one per problem, with a recovery message when it's fixed.

## How it works

```
 your servers                                     your monitoring host
┌───────────────────────────┐                    ┌───────────────────────────────┐
│ copan-agent (systemd)     │  HTTPS, outbound   │ nginx → copan-server          │
│  · CPU, memory, disk, net │ ─────────────────▶ │  · stores agent data          │
│  · sites from nginx config│                    │  · uptime, SSL, domain checks │
│  · lock files, versions   │                    │  · CVE and end-of-life sync   │
│  · systemd service status │                    │  · alerts, dashboard          │
└───────────────────────────┘                    │ Postgres + TimescaleDB        │
                                                 └───────────────────────────────┘
```

- Agents only connect out, so they work behind NAT. The server never connects to an agent.
- If the server is unreachable, the agent queues data on disk (up to 50 MB or 7 days) and sends it later.
- The agent is a single static binary with read-only access to your sites.

## Status

| Works today | Not built yet |
| --- | --- |
| Automatic site discovery from nginx, with stack and versions | The framework libraries themselves (`copan/laravel`, `copan-django`, `@copan/next`) |
| App health polled from each site's `health_url` ([contract](docs/app-health.md)) | |
| Outdated direct dependencies per site and across the fleet, from Packagist, npm and PyPI | |
| Lock files: `composer.lock`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `requirements.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock` | `bun.lockb` (binary; Bun 1.2+ writes the text `bun.lock`) |
| Uptime, SSL, domain expiry and DNS change checks | Content checks |
| CVEs from OSV.dev with CVSS v3.1 and v4.0 scores, end-of-life from endoflife.date | Upgrade plans |
| Alerts to Telegram, Slack, email and webhooks (generic, PagerDuty, Opsgenie) | Escalation and on-call rotations |
| Dashboard with admin and viewer roles | Agent self-update |

Alert channel secrets such as bot tokens are encrypted in Postgres with a key kept outside the database; see [Secret key](#secret-key).

## Network access

Open these before you install. The dashboard itself loads nothing from third parties.

### From the Çopan server (outbound)

| Host | Port | Used for | How often | If blocked |
| --- | --- | --- | --- | --- |
| `api.osv.dev` | 443 | Vulnerabilities (`/v1/querybatch`, `/v1/vulns/{id}`) | Hourly | Vulnerability data goes stale |
| `endoflife.date` | 443 | End-of-life dates (`/api/v1/products/…`) | Daily | End-of-life data goes stale |
| `repo.packagist.org`, `registry.npmjs.org`, `pypi.org` | 443 | Latest releases of direct dependencies (`/p2/…`, `/{name}`, `/pypi/{name}/json`) | Each package once a day | Outdated packages go stale |
| `api.telegram.org` | 443 | Telegram alerts | When an alert fires | Delivery is retried for a few hours, then marked failed |
| `hooks.slack.com` | 443 | Slack alerts | When an alert fires | Same |
| Your SMTP server | 587, or 465 / 25 | Email alerts | When an alert fires | Same |
| `events.pagerduty.com` or `api.opsgenie.com` (EU: `events.eu.pagerduty.com`, `api.eu.opsgenie.com`), or your webhook's host | 443 | Webhook alerts | When an alert fires | Same |
| `github.com`, `objects.githubusercontent.com` | 443 | Signed agent releases (`copan-server release add v0.3.0`) | When you publish a release | Copy the release files over and pass them to `release add` instead |
| `data.iana.org` | 443 | List of RDAP servers per TLD (`/rdap/dns.json`) | Daily | Domain checks show `unknown` |
| `whois.iana.org` | 43 | Finds the WHOIS server for TLDs without RDAP | Once per TLD | Domain checks for those TLDs show `unknown` |
| Your TLDs' RDAP servers | 443 | Domain expiry | Daily per domain | Domain checks show `unknown` |
| Your TLDs' WHOIS servers | 43 | Domain expiry, for TLDs without RDAP | Daily per domain | Domain checks show `unknown` |
| Every monitored site | 443, 80 | Uptime and SSL checks | Uptime every minute, SSL every 6 hours | **Sites are reported as down** |
| Your TLDs' nameservers and your domains' nameservers | 53 (UDP and TCP) | DNS checks, asked directly instead of through a cache | Every 15 minutes | DNS checks show `unknown` |
| Your DNS resolver | 53 | Name resolution | Always | All of the above fail |

RDAP and WHOIS servers depend on your domains. Common ones:

| TLD | Protocol | Host |
| --- | --- | --- |
| `.com`, `.net` | RDAP | `rdap.verisign.com` |
| `.org` | RDAP | `rdap.publicinterestregistry.org` |
| `.dev` | RDAP | `pubapi.registry.google` |
| `.uk` | RDAP | `rdap.nominet.uk` |
| `.tm` | WHOIS | `whois.nic.tm` |
| `.ru` | WHOIS | `whois.tcinet.ru` |
| `.io` | WHOIS | `whois.nic.io` |
| `.de` | WHOIS | `whois.denic.de` |

The full RDAP list is at <https://data.iana.org/rdap/dns.json>. For a WHOIS host, run `whois -h whois.iana.org tm`. RDAP servers can redirect and nameservers differ per domain, so if you filter by hostname, the simplest rule is to allow outbound TCP 443, 80, 43 and 53, and UDP 53. DNS checks try UDP first and fall back to TCP. If something on the network answers DNS queries itself, DNS checks show `unknown` and say so, rather than reporting your domains as broken.

`HTTPS_PROXY` is honoured for OSV, endoflife.date, the package registries, GitHub releases, Telegram, Slack, webhooks and RDAP. Email goes directly to your SMTP server. Uptime, SSL and WHOIS always connect directly.

### To the Çopan server (inbound)

| Port | From | Used for |
| --- | --- | --- |
| 443 | Every agent, and dashboard users | Agent data, `/install.sh`, `/download/*`, the dashboard |

`copan-server` listens on `127.0.0.1:8080` behind nginx. Keep Postgres private.

### From each monitored server (outbound)

| Host | Port | Used for |
| --- | --- | --- |
| Your Çopan server, e.g. `monitor.example.com` | 443 | Install script, agent binary and all agent data |
| Your DNS resolver | 53 | Resolving the Çopan server |

The agent contacts nothing else, and no inbound port is needed.

### Only when building from source

`proxy.golang.org`, `sum.golang.org` and `registry.npmjs.org` on port 443, plus Docker Hub if you use the Docker database below. You can build on another machine and copy the binaries over.

## Try it locally

You need Go 1.27.4+, Node 24+ and Docker.

```bash
docker compose -f deploy/docker-compose.yml up -d
```

```bash
(cd web && npm ci && npm run build) && mkdir -p bin && go build -o bin/copan-server ./cmd/copan-server
```

A key for channel secrets, once (the default location, `/var/lib/copan-server`, is for the service):

```bash
openssl rand -base64 32 > .copan-secret.key
```

```bash
export COPAN_DATABASE_URL='postgres://postgres:copan@127.0.0.1:55432/copan?sslmode=disable' COPAN_PUBLIC_URL=http://127.0.0.1:8080 COPAN_SECRET_KEY_FILE=$PWD/.copan-secret.key
```

```bash
bin/copan-server migrate
```

Create the first admin. There is no default account, and you'll be asked for a password of at least 10 characters:

```bash
bin/copan-server user add --email admin@example.com --name Admin --role admin
```

```bash
bin/copan-server serve
```

Open <http://127.0.0.1:8080>.

## Install in production

### 1. Build

Build on any machine with Go and Node:

```bash
(cd web && npm ci && npm run build)
mkdir -p bin
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w -X main.version=0.1.0" -o bin/copan-server ./cmd/copan-server
for arch in amd64 arm64; do
  CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags "-s -w -X main.version=0.1.0" -o bin/copan-agent-linux-$arch ./cmd/copan-agent
  (cd bin && sha256sum copan-agent-linux-$arch > copan-agent-linux-$arch.sha256)
done
```

Copy `bin/copan-server` to `/usr/local/bin/` on the monitoring host, and the `copan-agent-linux-*` files to `/var/lib/copan-server/dist/` (create it first). The server hands those to new agents.

### 2. Database

Install Postgres with the [TimescaleDB](https://docs.timescale.com/self-hosted/latest/install/) extension. Then, as the Postgres superuser:

```sql
CREATE ROLE copan LOGIN PASSWORD 'choose-a-password';
CREATE DATABASE copan OWNER copan;
\c copan
CREATE EXTENSION timescaledb;
```

### 3. Service

Create the service user:

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin copan-server
```

`/etc/copan-server/env` (owner `root:copan-server`, mode `0640`):

```ini
COPAN_DATABASE_URL=postgres://copan:choose-a-password@127.0.0.1:5432/copan?sslmode=disable
COPAN_PUBLIC_URL=https://monitor.example.com
```

`/etc/systemd/system/copan-server.service`:

```ini
[Unit]
Description=Çopan monitoring server
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
User=copan-server
EnvironmentFile=/etc/copan-server/env
StateDirectory=copan-server
StateDirectoryMode=0700
ExecStart=/usr/local/bin/copan-server serve --migrate
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now copan-server
```

### 4. nginx

Agents require HTTPS. The `True-Client-IP` line matters: the server trusts that header first, so nginx must overwrite it or clients could dodge the login rate limit.

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name monitor.example.com;

    ssl_certificate     /etc/letsencrypt/live/monitor.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/monitor.example.com/privkey.pem;

    client_max_body_size 16m;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header True-Client-IP $remote_addr;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
    }
}
```

### 5. First admin

```bash
sudo sh -c 'set -a; . /etc/copan-server/env; exec copan-server user add --email admin@example.com --name Admin --role admin'
```

## Add a server to monitor

In the dashboard, open **Settings → Servers**, enter a name and press **Add**. Run the command it shows on that server:

```bash
curl -fsSL https://monitor.example.com/install.sh | sudo sh -s -- --server https://monitor.example.com --enroll enroll_XXXXXXXX
```

The token works once and expires in 1 hour. Useful options:

| Option | Meaning |
| --- | --- |
| `--groups www-data,deploy` | Extra groups, so the agent can read your app directories (replaces the list given last time; the log groups below are separate) |
| `--release-key KEY` | Trust your own release signing key instead of the official one (agents you build yourself) |
| `--no-self-update` | Trust no release key: upgrade only with `install.sh` |
| `--binary PATH` | Install a local binary instead of downloading it |
| `--uninstall` | Remove the service and binary, keeping config and data |
| `--uninstall --purge` | Also remove the config, data and `copan` user |

Auth logs (SSH logins and failures, sudo, su, user and group changes) come from
the auth and authpriv entries of the systemd journal, so no rsyslog or
`/var/log/auth.log` is needed. Users limited to some sites can't see auth logs.

`install.sh` gives the agent read access to logs on its own: the
`systemd-journal` group (auth logs) and, where it exists, `adm` (nginx logs on
Debian/Ubuntu are `0640 www-data:adm`). They live in their own drop-in,
`copan-agent.service.d/logs.conf`, so `--groups` only needs the groups of your
app directories. Agents installed before this get them on the next
`curl … | sudo sh`. On RHEL-family systems nginx creates its logs without group
read; set `create 0640 nginx adm` in `/etc/logrotate.d/nginx` or give `copan`
an ACL.

To upgrade, run the same `curl … | sudo sh` without arguments, or roll out a
signed release to the whole fleet: `copan-server release add v0.3.0`, then
**Settings → Agent updates**. Agents verify every release against the release
key, a canary goes first, and a version that doesn't come up is rolled back.
See [docs/agent-updates.md](docs/agent-updates.md).

### Agent configuration

Sites are discovered from nginx automatically. An app nginx only knows as `proxy_pass http://127.0.0.1:3000` (Next.js, mostly) is followed through pm2: the uid listening on the port (`/proc/net/tcp`), that user's `~/.pm2/dump.pm2`, and the app's `pm_cwd`/script there. That needs `pm2 save` (done by any `pm2 startup` setup) and read access to the dump; `copan-agent scan` names the exact `setfacl` when it's missing. pm2 running as root keeps it under the 0700 `/root`:

```bash
setfacl -m u:copan:x /root && setfacl -m u:copan:rx /root/.pm2 && setfacl -m u:copan:r /root/.pm2/dump.pm2
```

The dump also holds the apps' environment (secrets included); the agent reads only cwd, script, args, `PORT` and the Node version from it.

Edit `/etc/copan/agent.yaml` only to correct discovery or add what it can't find, such as an app not run by pm2:

```yaml
server_url: https://monitor.example.com

sites:
  - domain: shop.example.com
    path: /var/www/shop-front
    stack: nextjs        # laravel, django or nextjs
    runtime:
      node: "20.11"
    health_url: http://127.0.0.1:3000/api/_health   # polled every minute, see docs/app-health.md
    health_token: 3f6c0d4b9a8e7f21c5d0e9b8a7f6c5d4   # optional; the app's COPAN_HEALTH_TOKEN

services:
  watch:
    - laravel-horizon    # added to the built-in list (nginx, php*-fpm, postgresql, redis, …)
  ignore:
    - docker
```

See [deploy/agent.yaml](deploy/agent.yaml) for every option. To see what the agent finds without sending anything:

```bash
sudo -u copan copan-agent scan
```

## Alerts

Add a channel in **Settings → Alert channels**, or with `copan-server channel add`. Until a channel exists, alerts appear in the dashboard but aren't sent anywhere. Each channel's config is encrypted on the server ([Secret key](#secret-key)).

| Type | Config |
| --- | --- |
| `telegram` | `{"bot_token": "123456789:AA…", "chat_id": "-1001234567890"}`. Create the bot with [@BotFather](https://t.me/BotFather) and add it to the chat. |
| `slack` | `{"webhook_url": "https://hooks.slack.com/services/…"}`, an incoming webhook. Mattermost's compatible webhooks work too. |
| `email` | `{"host": "smtp.example.com", "username": "…", "password": "…", "from": "Çopan <alerts@example.com>", "to": ["ops@example.com"]}`. STARTTLS on port 587 by default; `"port": 465` (or `"security": "tls"`) uses TLS from the start; `"none"` only to a mail server on localhost. A resolution is a reply to its alert, so both land in one thread. |
| `webhook` | `{"url": "https://…", "secret": "…"}`: JSON with the alert (`event`, `message`, `alert.id`, `rule`, `subject`, `severity`, `title`, `detail`, `opened_at`, `resolved_at`). |
| `webhook` + PagerDuty | `{"preset": "pagerduty", "routing_key": "<Events API v2 integration key>"}`. A resolved alert resolves the incident. |
| `webhook` + Opsgenie | `{"preset": "opsgenie", "api_key": "<API integration key>"}`. A resolved alert closes the Opsgenie alert. |

A generic webhook with a `secret` carries `X-Copan-Timestamp` and `X-Copan-Signature: sha256=<hex>`, the HMAC-SHA256 of `<timestamp>.<body>` with the secret. Recompute it, compare in constant time, and reject timestamps older than a few minutes:

```go
mac := hmac.New(sha256.New, []byte(secret))
fmt.Fprintf(mac, "%s.", r.Header.Get("X-Copan-Timestamp"))
mac.Write(body)
ok := hmac.Equal([]byte("sha256="+hex.EncodeToString(mac.Sum(nil))), []byte(r.Header.Get("X-Copan-Signature")))
```

**Test** in the dashboard sends a test message. For PagerDuty and Opsgenie it opens a low-priority incident (PagerDuty severity `info`, Opsgenie `P5`) and resolves it at once; whether that notifies anyone depends on the service's urgency or notification rules.

| Alert | Fires when |
| --- | --- |
| Site down | 2 failed uptime checks in a row |
| SSL expiring | One alert per certificate that notifies once at 20, 15 and 7 days before expiry (warning), at 5 days, 2 days and the last day (critical), and when it expires or turns invalid; nothing in between. Days and the critical point are set in **Settings → Alert thresholds**. A check that can't connect keeps the last certificate, so it doesn't resolve and re-send the alert. Renewal resolves it |
| Domain expiring | Registration expires in under 30 days |
| Agent silent | No report for 3 minutes |
| Disk full | Space or inodes of a mount over 85% (warning), over 95% (critical) |
| CPU high | CPU usage averaged over 85% (warning), over 95% (critical) for 10 minutes |
| Memory high | Memory in use averaged over 90% (warning), over 95% (critical) for 5 minutes |
| Network high | An interface's traffic in or out averaged above a set Mbit/s for 5 minutes; off until you set it |
| High load | Load above 2× CPU cores for 10 minutes |
| Service failed | A watched systemd service has failed |
| Vulnerable dependency | High or critical CVE in a direct dependency |
| End of life | A runtime, framework or OS is past its end-of-life date |
| Nameservers changed | The registry lists different nameservers than were approved (critical) |
| DNS changed | A hostname's or domain's records differ from the approved ones; critical if the hostname no longer points at the server hosting the site |
| DNS broken | No nameserver answers, a hostname doesn't exist, or a CNAME points at a name that doesn't resolve (2 runs in a row) |
| App unhealthy | The site's health endpoint answers `fail`, or can't be read, twice in a row (critical); `warn` twice in a row is "App degraded" (warning) |
| Failed jobs growing | The app's failed jobs count is higher than an hour ago |
| Scheduler not running | The app's scheduler last ran more than 5 minutes before its latest health answer |

CPU, memory, disk and network thresholds are set in **Settings → Alert thresholds**: fleet defaults, and overrides per server. 0 turns a level off. An alert that goes from warning to critical notifies again.

The first DNS check of a domain is approved as it is. After that, any difference stays an alert until an admin presses **Accept change** on the site page, or DNS goes back. For hostnames behind a load balancer or CDN whose addresses rotate, turn on **Ignore address changes**.

Metrics and check history are kept for 90 days.

## Command line

`copan-server` reads the same environment variables as the service:

| Variable | Meaning | Default |
| --- | --- | --- |
| `COPAN_DATABASE_URL` | Postgres connection string | Required |
| `COPAN_PUBLIC_URL` | URL agents use to reach this server | |
| `COPAN_LISTEN` | Listen address | `127.0.0.1:8080` |
| `COPAN_DOWNLOAD_DIR` | Agent binaries for `/download` | `/var/lib/copan-server/dist` |
| `COPAN_SECRET_KEY_FILE` | File with the key that encrypts channel secrets | `/var/lib/copan-server/secret.key` |
| `COPAN_SECRET_KEY` | The key itself, base64; wins over the file | |

### Secret key

Channel configs (bot tokens; later SMTP passwords and webhook URLs) are encrypted with AES-256-GCM, so a database dump or backup doesn't contain them. The key is 32 random bytes, base64:

- `serve` creates it at `/var/lib/copan-server/secret.key` (mode `0600`) on first start if neither variable is set, and logs that it did. Channels stored before encryption are encrypted at that start.
- **Back the key up separately from the database.** Without it, stored channels can't be opened and have to be added again; nothing else is lost.
- A path in `COPAN_SECRET_KEY_FILE` that doesn't exist is an error rather than a new key, so a typo can't make every channel unreadable.
- `channel add` and `channel test` read the key but never create it: run them as root or as the service user, so they can read the key file.

| Command | What it does |
| --- | --- |
| `copan-server serve [--migrate]` | Run the server and background jobs |
| `copan-server migrate` | Apply database migrations |
| `copan-server enroll --name web-01` | Add a server and print its one-time token |
| `copan-server user add\|list\|passwd\|role\|disable\|enable\|remove` | Manage dashboard users |
| `copan-server channel add\|list\|test\|enable\|disable\|remove\|types` | Manage alert channels |
| `copan-server alerts [--all]` | Show alerts |
| `copan-server checks` | Show external check results |
| `copan-server vulns [sync]` | Show vulnerabilities, or query OSV now |
| `copan-server eol [sync]` | Show end-of-life status, or refresh now |
| `copan-server packages --name laravel/framework` | Show where a package is used |

## Development

```
cmd/            copan-server and copan-agent entry points
internal/agent  collectors, nginx parser, lock files, disk queue
internal/server ingest, checks, vulns, alerts, notify, jobs, API, auth
proto/, gen/    agent protocol (ConnectRPC) and generated code
migrations/     goose SQL migrations (embedded)
queries/        sqlc SQL queries
web/            React dashboard, embedded with go:embed
deploy/         install script, agent systemd unit, dev database
```

Run the tests against the Docker database:

```bash
COPAN_TEST_DATABASE_URL='postgres://postgres:copan@127.0.0.1:55432/postgres?sslmode=disable' go test ./...
```

Regenerate code after changing `proto/` or `queries/`:

```bash
go tool buf generate && go tool sqlc generate
```

Run the dashboard with hot reload against a running server:

```bash
cd web && COPAN_API=http://127.0.0.1:8080 npm run dev
```
