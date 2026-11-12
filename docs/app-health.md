# App health endpoint

The contract between copan-agent and the framework libraries:
`copan/laravel` (Composer), `copan-django` (pip) and `@copan/next` (npm). A
library adds one HTTP endpoint to the app; the agent on the same machine
polls it every minute and reports to the server. The libraries never talk
to the server.

This document is the reference for the libraries. What the agent sends on
is `AppHealth` in [`proto/copan/agent/v1/agent.proto`](../proto/copan/agent/v1/agent.proto).

## Agent side

`/etc/copan/agent.yaml`, per site:

```yaml
sites:
  - domain: shop.example.com
    path: /var/www/shop
    health_url: http://127.0.0.1/copan/health   # through nginx, or the app's own port
    health_token: 3f6c0d4b9a8e7f21c5d0e9b8a7f6c5d4   # optional, see Authentication
```

The agent sends:

```http
GET /copan/health HTTP/1.1
Accept: application/json
User-Agent: copan-agent/<version>
Authorization: Bearer <health_token>      (only when health_token is set)
```

It waits 5 seconds at most, doesn't follow redirects, doesn't use a proxy,
and reads at most 256 KiB of the answer.

## Authentication

The endpoint tells anyone who can reach it how the app is doing, so:

- Answer only requests from loopback (`127.0.0.1`, `::1`), **or** with
  `Authorization: Bearer <token>` matching the token the app is configured
  with (`COPAN_HEALTH_TOKEN`). Compare in constant time.
- Behind a reverse proxy the request comes from the proxy, so loopback is
  not enough there: use the token.
- Anything else gets `404`, not `401`: don't advertise the endpoint.

## Response

`Content-Type: application/json`. HTTP `200` when `status` is `ok` or
`warn`, `503` when it is `fail`.

```json
{
  "status": "warn",
  "checks": [
    { "name": "database", "status": "ok", "duration_ms": 3 },
    { "name": "cache", "status": "ok", "duration_ms": 1 },
    { "name": "queue", "status": "warn", "message": "12 jobs waiting longer than 5 minutes" },
    { "name": "storage", "status": "ok", "message": "41% used" }
  ],
  "failed_jobs": 3,
  "queue_size": 12,
  "scheduler_last_run_at": "2026-11-12T10:41:00Z",
  "pending_migrations": 0,
  "debug": false,
  "environment": "production"
}
```

| Field | Type | Required | Meaning |
| --- | --- | --- | --- |
| `status` | `"ok"`, `"warn"`, `"fail"` | yes | The worst of `checks`, or the library's own judgement. `fail`: the app can't serve requests (database unreachable). `warn`: it can, with something to look at. |
| `checks` | array | yes, may be empty | What the library checked. Names are free text, but use these for the common ones: `database`, `cache`, `queue`, `storage`, `scheduler`, `migrations`. |
| `checks[].status` | `"ok"`, `"warn"`, `"fail"` | yes | |
| `checks[].message` | string | no | One line for people, shown on the site page and in alerts. No secrets: no DSNs, no passwords. |
| `checks[].duration_ms` | integer | no | How long the check took. |
| `failed_jobs` | integer | if the app has a queue | Failed jobs currently stored (Laravel's `failed_jobs`, Celery's failed results). Çopan alerts when it grows. Omit it, rather than send `0`, when there is no queue. |
| `queue_size` | integer | no | Jobs waiting. |
| `scheduler_last_run_at` | RFC 3339 time | if the app has a scheduler | When the scheduler last ran (`schedule:run`, Celery beat, a cron route). Çopan alerts when it is more than 5 minutes old. Omit it when there is no scheduler. |
| `pending_migrations` | integer | no | Migrations not applied yet. |
| `debug` | boolean | no | Debug mode is on (`APP_DEBUG`, `DEBUG = True`). Should be `false` in production; libraries may also report it as a `warn` check. |
| `environment` | string | no | `production`, `staging`, ... |

Unknown fields are ignored, so libraries can add fields before the agent
knows them. Keep the endpoint cheap: it runs every minute. Time out each
check after a second or two and report it as `fail` rather than make the
whole answer late.

## How the agent reads it

| Answer | Reported status |
| --- | --- |
| JSON with `status` `ok`, `warn` or `fail` | that status, whatever the HTTP code |
| HTTP 5xx without the JSON above | `fail` |
| Anything else: connection refused, timeout, a redirect, HTTP 4xx, HTML, invalid JSON | `unreachable`, with the reason |

## What Çopan does with it

- **App unhealthy** (critical): `fail` or `unreachable` twice in a row.
- **App degraded** (warning): `warn` twice in a row.
- **Failed jobs growing** (warning): `failed_jobs` is higher than an hour ago.
- **Scheduler not running** (critical): `scheduler_last_run_at` more than 5 minutes before the poll.

The site page shows the latest answer: every check, queue numbers, scheduler,
pending migrations, debug mode and environment.
