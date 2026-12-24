# Çopan — project context

Çopan (Turkmen for "shepherd") is a self-hosted monitoring panel for a fleet of ~60 websites
our company supports. Stacks in the fleet: Laravel, Django, Next.js. The goal is one dashboard
that answers: what is down, what is broken inside apps, what is outdated or vulnerable, and
alerts on all of it.

The unique value (not covered by Grafana/Netdata/Oh Dear) is the **fleet inventory**: which site
runs which runtime/framework version, which packages are vulnerable or EOL, across all sites.

## Repositories (GitHub org: `copanhq`, display name "Çopan")

- `copanhq/copan` — THIS monorepo: agent + server + dashboard (one Go module + `web/`)
- `copanhq/copan-laravel` — composer package `copan/laravel` (health endpoint)
- `copanhq/copan-django` — pip package `copan-django` (health endpoint)
- `copanhq/copan-next` — npm package `@copan/next` (health route)
- `copanhq/.github` — public, `profile/README.md`

Framework libraries only expose a local health endpoint that the agent polls. They never talk
to the server directly.

## Architecture

```
[site servers]                                   [monitor.company.tm]
copan-agent (Go, systemd)  ── HTTPS, outbound ──▶ nginx ─▶ copan-server (Go)
  ├─ OS metrics (gopsutil)                                  ├─ ingest (agent API)
  ├─ site discovery from nginx configs                      ├─ external checks: uptime/SSL/domain/DNS
  ├─ lock-file parsing → PURLs                              ├─ vulns: OSV querybatch + endoflife.date
  ├─ runtime versions                                       ├─ alerts → Telegram
  └─ polls app health endpoints (framework libs)            ├─ JSON/Connect API for dashboard
                                                            └─ embedded React dashboard (go:embed)
                                                          Postgres + TimescaleDB
```

- Agents PUSH (outbound only, works behind NAT). Server never connects to agents.
- Auth: per-server bearer token; server stores only the token hash.
- Agent buffers to local disk when the server is unreachable.
- External checks (uptime, SSL, domain expiry, DNS) run from the server, not the agent.

## Tech decisions

| Area                   | Choice                                                                                                                                                                                                                                                                                                                                                                                                                  |
| ---------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Agent                  | Go, single static binary, systemd unit, `gopsutil`                                                                                                                                                                                                                                                                                                                                                                      |
| Server                 | Go (decided: Go, not Laravel)                                                                                                                                                                                                                                                                                                                                                                                           |
| Router                 | `go-chi/chi/v5`                                                                                                                                                                                                                                                                                                                                                                                                         |
| DB                     | Postgres + TimescaleDB (metrics hypertable), `jackc/pgx/v5`                                                                                                                                                                                                                                                                                                                                                             |
| Queries                | `sqlc`                                                                                                                                                                                                                                                                                                                                                                                                                  |
| Migrations             | `pressly/goose/v3`, embedded                                                                                                                                                                                                                                                                                                                                                                                            |
| Jobs/scheduler         | `riverqueue/river` (Postgres-backed, no Redis)                                                                                                                                                                                                                                                                                                                                                                          |
| Sessions               | `alexedwards/scs/v2` + bcrypt                                                                                                                                                                                                                                                                                                                                                                                           |
| Dashboard              | React + Vite + shadcn/ui + Recharts, built to `web/dist`, embedded via `go:embed`                                                                                                                                                                                                                                                                                                                                       |
| Agent↔server transport | Leaning **ConnectRPC** (`connectrpc.com/connect`, schemas in `proto/`, `buf`). Reasons: fleet of mixed agent versions → `buf breaking` in CI; one proto → Go + TS (`@connectrpc/connect-web`) clients; server-stream for future commands. Works over HTTP/1.1 behind plain `proxy_pass`. Plain JSON is the fallback if we want to prototype faster. Not using raw gRPC (needs HTTP/2 end-to-end; middleboxes break it). |
| Vulns                  | OSV.dev `POST /v1/querybatch` by PURL (returns IDs), details via `GET /v1/vulns/{id}`, cached in `vulns` table. Dedupe PURLs across fleet, run daily.                                                                                                                                                                                                                                                                   |
| EOL                    | endoflife.date (PHP, Node, Python, Laravel, Django, Next.js)                                                                                                                                                                                                                                                                                                                                                            |
| Alerts                 | Telegram bot first; email later                                                                                                                                                                                                                                                                                                                                                                                         |

## Repo layout (target)

```
copan/
├── cmd/copan-server/main.go
├── cmd/copan-agent/main.go
├── cmd/copan-release/        # agent .deb + signed apt repository
├── proto/copan/agent/v1/agent.proto
├── gen/                      # buf-generated code
├── internal/
│   ├── protocol/             # shared constants/helpers (if any beyond proto)
│   ├── agent/                # collectors: os, nginx, laravel, django, nextjs, apphealth
│   └── server/
│       ├── ingest/
│       ├── checks/           # river jobs
│       ├── vulns/
│       ├── alerts/
│       └── api/
├── migrations/               # goose SQL
├── queries/                  # sqlc SQL
├── web/                      # Vite + React; web/embed.go exposes Dist
├── deploy/                   # install.sh, deb/ (agent package: units, scripts, pin), docker-compose
├── buf.yaml, buf.gen.yaml, sqlc.yaml, go.mod
```

Agent binary must not import server packages (keeps it small: no pgx/chi).

## Agent details

Collector interface:

```go
type Collector interface {
    Name() string
    Interval() time.Duration // os: 30s, inventory: 6h + on lock-file hash change
    Collect(ctx context.Context) (any, error)
}
```

Site discovery:

- Parse `/etc/nginx/sites-enabled/*`: `server_name`, `root`, `proxy_pass`.
- Stack detection: `artisan` + `composer.lock` → laravel; `manage.py` → django; `next.config.*` → nextjs.
- PHP version from fpm socket in nginx config (`php8.2-fpm.sock`); Python from `venv/pyvenv.cfg`;
  Node from the binary used by systemd/pm2.
- Next.js behind `proxy_pass` can't be resolved to a path → manual override in `agent.yaml`.
- Lock files: `composer.lock`, `package-lock.json` / `pnpm-lock.yaml`, `poetry.lock` / `uv.lock` / `requirements.txt` → PURLs.
- Lock-file hash change = deploy detected.

`/etc/copan/agent.yaml`:

```yaml
server_url: https://monitor.company.tm
token_file: /var/lib/copan/token
sites:
  - domain: shop.company.tm
    path: /var/www/shop-front
    stack: nextjs
    health_url: http://127.0.0.1:3000/api/_health
```

Security: dedicated user, read-only access, outbound only.

Releases: Debian package in a gpg-signed apt repo (`cmd/copan-release`, run by hand on the release
machine; no GitHub in the flow), served by copan-server at `/apt`, channels `canary` and `stable`;
`copan-agent-update.timer` upgrades hourly with apt-get. See `docs/agent-releases.md`. The fleet is all Ubuntu.

## Data model (core)

```sql
servers(id, name, token_hash, os jsonb, last_seen_at)
sites(id, server_id, domain, stack, path, runtime jsonb, framework_version, lock_hash, deployed_at)
packages(id, ecosystem, name, version, purl UNIQUE)
site_packages(site_id, package_id, is_direct)
vulns(id PK, aliases text[], severity, summary, fixed_in jsonb)
package_vulns(package_id, vuln_id)
checks(site_id, type, status, payload jsonb, checked_at)      -- uptime/ssl/domain/health
metrics(time, server_id, name, value)                         -- Timescale hypertable
alerts(id, rule, subject_type, subject_id, state, opened_at, resolved_at)
```

## Default alert rules

- Site down on 2 consecutive checks
- SSL reminders at 20/15/7 days (warning), 5/2/1 days (critical), one escalating alert per cert, days configurable (Settings → Alert thresholds); domain < 30 days
- Disk > 85/95%, CPU > 85/95% for 10 min, RAM > 90/95% for 5 min, network off by default (Settings → Alert thresholds, fleet + per-server); load > cores×2 for 10 min
- Agent silent > 3 min
- New high/critical CVE in a direct dependency
- `failed_jobs` growing / scheduler not run > 5 min (needs framework libs)

Dedup: one open alert per (rule, subject); send a recovery message on resolve.

## Feature plan

MVP: inventory (servers, sites, auto-discovery, stack/versions, packages), uptime, SSL, domain
expiry, OS metrics, service status (nginx/php-fpm/postgres/redis), CVEs (OSV), EOL, Telegram alerts
with dedup, fleet overview with health score, per-site page, one-command agent install, users/roles.

v2: deploy history (commit, date, package diff), client/owner per site, "where is package X@Y"
search, DNS change tracking, content checks, OS security updates, backup freshness, app health
via framework libs (DB/cache/queue/failed jobs/scheduler/pending migrations/debug=true), outdated
packages, upgrade plan, maintenance windows, custom thresholds, audit log.

v3: public status pages, Docker monitoring, log error counts, open ports/security headers,
escalation/on-call/email, monthly PDF report per client, client access, public API.

## Build order

1. Agent: OS + nginx discovery + lock files; ingest endpoint; servers/sites list in UI
2. External checks (uptime/SSL/domain) + Telegram alerts
3. OSV + EOL, "vulnerabilities across fleet" screen
4. Framework health libs, charts, agent apt package

## Branding

- Name: Çopan (repo/CLI names without diacritics: `copan`, `copan-agent`, `copan-server`)
- Logo: "Ýaşuly" — elder in a big curly telpek with a beard; one eye closed, one open in accent
- Colors: ink `#0F1F1A`, paper `#F3F5EF`, cream `#F1E7D3`, accent mint `#3DDC97`
- Font: Space Grotesk (wordmark "çopan", lowercase)

## Owner preferences

- Concise, technically dense answers with concrete code
- Exact, ready-to-use configs, no placeholder templates
- Primary stack: Go and PHP/Laravel; strong Postgres, Docker, Nginx background
