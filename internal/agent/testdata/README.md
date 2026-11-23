# Agent fixtures

Fictional servers shared by the agent packages (`nginx`, `discover`, later lock-file
parsing). Every domain is under `example.com` (RFC 2606) or `.internal`; no real
fleet configs go in this repo.

Each host is a filesystem root:

```bash
go run ./cmd/copan-agent scan --root internal/agent/testdata/web-mixed --pretty
```

- `etc/nginx/`: stock Debian files (`mime.types`, `fastcgi*`, `*_params`,
  `snippets/fastcgi-php.conf`, `snippets/snakeoil.conf`) are unmodified, except
  `proxy_params`, which is the classic pre-Debian-13 version on all hosts.
- `sites-available/` mirrors `sites-enabled/` as plain files. Real servers use
  symlinks; fixtures must not, because absolute symlinks escape `--root`. Files
  that exist only in `sites-available/` are disabled and must never be reported.
- App dirs (`var/www`, `srv`, `opt`, `home`) hold only what discovery looks at:
  `artisan` + `composer.json`/`composer.lock`, `manage.py` + `pyvenv.cfg`,
  `next.config.*` + `package.json`/`package-lock.json`. Release symlinks
  (`current -> releases/N`) are relative so they stay inside the root.
- web-next also has `etc/passwd`, `proc/net/tcp{,6}` and `home/deploy/.pm2/dump.pm2`:
  what pm2 resolution reads for proxy-only apps.

Validate nginx configs after any edit (real `nginx -t` in Docker, certs generated on the fly):

```bash
./check.sh
```

Golden output: `../nginx/testdata/*.extract.golden.json`, `../discover/testdata/*.golden.json`,
`../lockfile/testdata/fixtures.golden.json`.
Regenerate with `-update` and review the diff against the tables below.

## Expected discovery results

### web-laravel (Ubuntu 22.04, PHP-FPM)

| Domains                                    | Stack   | Path                   | Runtime    | Why it's here                                                                                                   |
| ------------------------------------------ | ------- | ---------------------- | ---------- | --------------------------------------------------------------------------------------------------------------- |
| `shop.example.com`, `www.shop.example.com` | laravel | `/var/www/shop`        | php 8.2    | Laravel docs config after `certbot --nginx`: `listen` at the bottom, port-80 block is `if` + `return 404`       |
| `crm.example.com`                          | laravel | `/var/www/crm/current` | php 7.4    | Deployer release symlink; FPM via upstream `php74_crm` → pool socket `php7.4-fpm-crm.sock`; old `listen ... http2` |
| `legacy.example.com`, `legacy.internal`    | laravel | `/home/legacy/www`     | —          | FPM on TCP `127.0.0.1:9000` → warning, set `runtime.php` in agent.yaml                                          |
| `blog.example.com`                         | unknown | —                      | php 8.3    | `root $app_root/public` → host warning (variable) + site warning (path unknown)                                 |

Not reported: `_` (stock `default`), the 80→443 redirect blocks, `promo2023.example.com` (disabled).
`include /etc/letsencrypt/options-ssl-nginx.conf` lives outside `/etc/nginx`.
The `listen ... http2` deprecation warning from `check.sh` is expected.

### web-django (Debian 12, gunicorn / uWSGI)

| Domains              | Stack   | Path             | Runtime       | Why it's here                                                                                                                                       |
| -------------------- | ------- | ---------------- | ------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| `portal.example.com` | django  | `/srv/portal`    | python 3.12.8 | Walk up from `alias /srv/portal/staticfiles/`; upstream → `unix:/run/gunicorn/portal.sock`; uv-style `.venv/pyvenv.cfg` (`version_info`). The port-80 block's only root is the ACME webroot: ignored, not a second site |
| `docs.example.com`   | django  | `/home/docs/app` | python 3.11.2 | `uwsgi_pass` unix socket; venv-style `pyvenv.cfg` (`version`)                                                                                       |
| `api.example.com`    | unknown | —                | —             | `STATIC_ROOT` `/var/www/api/static/` is outside the code dir (`/opt/api/app`), so no markers are found. With override `path: /opt/api/app` → django, python 3.11.2 |

Not reported: the `stream {}` TCP proxy, `sites-enabled/portal.example.com.conf.save` (glob is `*.conf`).
Lexer cases in `api.example.com.conf`: `;` and `'` inside a double-quoted CSP header,
single-quoted value, `#` inside a quoted `return` body, quoted regex with `{4}` braces.

### web-next (Ubuntu 24.04, pm2 / systemd)

| Domains                                    | Stack   | Path                 | Why it's here                                                                                               |
| ------------------------------------------ | ------- | -------------------- | ----------------------------------------------------------------------------------------------------------- |
| `app.example.com`                          | nextjs  | `/var/www/app-front` | Walk up from `alias /var/www/app-front/.next/static/`; upstream `app_front` → `127.0.0.1:3000`               |
| `example.com`                              | nextjs  | `/var/www/marketing` | Static export (`root .../out`). Has `default_server` but is a real site                                     |
| `landing.example.com`, `promo.example.com` | nextjs  | `/opt/landing`       | `output: "standalone"`, proxy-only on `:3100`: `proc/net/tcp` says uid 1001 listens → `/etc/passwd` → `/home/deploy/.pm2/dump.pm2` app `landing` (`PORT` 3100, script `.next/standalone/server.js`) |

Not reported: `_` (`00-redirect-https`), `www.example.com` (redirect only).
Also: site files without `.conf`, a `map` block with a `''` key, upstream in the same file as the server.
Node versions come from the pm2 dump: app-front 20.18.1 (`npm start`, cluster of 2), landing 18.20.4.
The dump's env holds a fake `DATABASE_URL` and a `NAME` key: neither may show up in the output.

### web-mixed (one block, two apps)

| Domains                                                         | Stack   | Path                      | Runtime | Why it's here                                                                                                                                         |
| --------------------------------------------------------------- | ------- | ------------------------- | ------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| `market.example.com`                                            | laravel | `/var/www/market-backend` | php 8.4 | `root` + PHP-FPM on API/admin prefixes; nested `location ~ \.php$` inside `location ^~ /admin`                                                        |
| `market.example.com`                                            | unknown | —                         | —       | Same block, `location / { proxy_pass http://127.0.0.1:3001; }` → a second app. With override `path: /var/www/market-frontend` → nextjs, Laravel site untouched |
| `tenants.example.com` (+ patterns `*.tenants.example.com`, regex) | laravel | `/var/www/saas/current`   | php 8.3 | Whole PHP `location` comes from `include snippets/php83-tenant.conf`; regex `server_name` is quoted (has `{3,32}`), spans two lines, kept case-sensitive |
| `oldapi.example.com`                                            | laravel | `/var/www/oldapi`         | php 8.1 | CRLF line endings                                                                                                                                     |

Not reported: `localhost` (`conf.d/status.conf`, `stub_status` on `127.0.0.1:8080`).

## Lock files

Trimmed but structurally real (extra fields like `dist`, `integrity`, `resolved` are kept
so parsers are tested against what tools actually write).

| App                                   | Files                                  | Cases covered                                                                                   |
| ------------------------------------- | -------------------------------------- | ----------------------------------------------------------------------------------------------- |
| web-laravel `/var/www/shop`           | `composer.lock`, `package-lock.json` v3 | `v`-prefixed tags, dev packages, Vite deps next to Composer, nested `vite/node_modules/esbuild`  |
| web-laravel `/var/www/crm/current`    | `composer.lock`                        | read through a release symlink; branch version `dev-main`; EOL Laravel 8 / PHP 7.4              |
| web-laravel `/home/legacy/www`        | `composer.lock`                        | `"packages-dev": null` (Composer 1), Laravel 6                                                  |
| web-django `/srv/portal`              | `requirements.txt` (pip-compile)       | `# via -r requirements.in` decides direct; extras `psycopg[binary]`; env markers                |
| web-django `/home/docs/app`           | `requirements.txt` (hand-written)      | `--hash` continuation, `-e git+…` and `>=` lines skipped with warnings, mixed-case names        |
| web-django `/opt/api/app`             | `requirements.txt` (`pip freeze`)      | no `# via`: every line counts as direct (only reached through an agent.yaml override)           |
| web-next `/var/www/app-front`         | `package-lock.json` v3                 | scoped `@next/env`, npm alias `string-width-cjs`, `devOptional`, optional platform binaries, nested `next/node_modules/postcss` |
| web-next `/var/www/marketing`         | `package-lock.json` v2                 | both `packages` and `dependencies` present; `packages` wins                                     |
| web-next `/opt/landing`               | `package-lock.json` v1                 | npm 6 `dependencies` tree, `npm:` alias syntax, EOL Next 12 (path found through pm2)            |
