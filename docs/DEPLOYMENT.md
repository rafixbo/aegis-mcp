# Aegis MCP — Deployment Guide

Aegis is a single Node.js process with a single SQLite file. There is no
build-time service mesh to operate: run it on your workstation, a homelab
box, or a small VPS, and keep it local unless you deliberately expose it
behind authentication and TLS.

Requirements: **Node.js ≥ 22** (built-in `node:sqlite`), zero runtime
dependencies. Build once with the project's npm scripts (`npm run build`
compiles TypeScript to `dist/`), then run the CLI/server entry point as
documented in the README. Exact flags are shown by `--help`; this guide
covers the deployment shapes and the operational decisions around them.

## Configuration

Configuration is via CLI options / environment, depending on how you
launch it. The knobs that exist in the server API
(`createServer` / `startServer` in `src/server/`) are:

| Option | Meaning | Guidance |
| --- | --- | --- |
| `port` | HTTP port to bind | Pick an unprivileged port, e.g. `8787` |
| `host` | Bind address | `127.0.0.1` for local use (recommended default posture) |
| `dataPath` | SQLite database file | Put it on backed-up disk; one file is the whole state |
| `adminPassword` | Enables API auth (`Bearer` / `x-aegis-key`) | **Required** before any non-localhost exposure |
| `demo` | Demo mode / seed behaviour | First-run exploration only |
| `publicDir` | Dashboard assets directory | Defaults to the bundled `public/` |

Equivalent environment variables, when using the CLI wrapper, follow the
usual convention — check `--help` for the exact names in your build:

```bash
# Illustrative — confirm names with --help in your checkout
PORT=8787
HOST=127.0.0.1
AEGIS_DATA=/var/lib/aegis/aegis.db
AEGIS_ADMIN_PASSWORD='<long random password>'
```

Never commit a real admin password or a populated database to git. The
database contains server commands, paths, approvals, and audit history
(secrets redacted, but still sensitive).

## Option 1 — Local workstation (recommended)

The intended deployment. Aegis runs beside the MCP clients it protects.

```bash
npm install        # dev dependencies for the build only
npm run build
# start the server on localhost (see README for the exact command)
```

- Bind `127.0.0.1`. No admin password is strictly required on a
  single-user machine, but setting one is harmless and protects against
  other local processes/users reaching the API.
- Open the dashboard, seed demo data to explore, then register real
  servers (see [`USER-GUIDE.md`](USER-GUIDE.md)).
- Keep the database in your home directory or project data folder and
  include it in your normal backups.

## Option 2 — Docker

A minimal image needs only Node ≥ 22 and the built project. Illustrative
`Dockerfile` (adapt to the repo layout in your checkout):

```dockerfile
FROM node:22-alpine
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts
COPY . .
RUN npm run build && npm prune --omit=dev
ENV HOST=0.0.0.0 PORT=8787 AEGIS_DATA=/data/aegis.db
VOLUME ["/data"]
EXPOSE 8787
# Replace with the project's server start command (see README)
CMD ["node", "dist/cli.js", "serve"]
```

```bash
docker build -t aegis-mcp .
docker run -d --name aegis \
  -p 127.0.0.1:8787:8787 \
  -v aegis-data:/data \
  -e AEGIS_ADMIN_PASSWORD='<long random password>' \
  aegis-mcp
```

Notes:

- Publish the port on `127.0.0.1` unless a reverse proxy fronts it.
- The named volume holds the SQLite file; back the volume up.
- The stdio proxy spawns MCP servers as child processes. Inside a
  container, those servers (and their credentials/files) must also live
  in the container — for workstation MCP setups, running Aegis directly
  on the host is usually simpler and more truthful.

## Option 3 — systemd (Linux server / homelab)

```ini
# /etc/systemd/system/aegis-mcp.service
[Unit]
Description=Aegis MCP security gateway
After=network.target

[Service]
Type=simple
User=aegis
WorkingDirectory=/opt/aegis-mcp
Environment=HOST=127.0.0.1
Environment=PORT=8787
Environment=AEGIS_DATA=/var/lib/aegis/aegis.db
EnvironmentFile=/etc/aegis-mcp.env
ExecStart=/usr/bin/node dist/cli.js serve
Restart=on-failure
RestartSec=3
# Hardening
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/aegis
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

```bash
sudo useradd --system --home /var/lib/aegis aegis
sudo install -d -o aegis -g aegis /var/lib/aegis
echo 'AEGIS_ADMIN_PASSWORD=<long random password>' | sudo tee /etc/aegis-mcp.env
sudo chmod 600 /etc/aegis-mcp.env
sudo systemctl daemon-reload
sudo systemctl enable --now aegis-mcp
curl -s http://127.0.0.1:8787/api/health
```

Adjust `ExecStart` to the project's actual start command. If the proxy
must spawn MCP servers, the `aegis` user needs access to those server
binaries and whatever files/credentials they legitimately use — grant
narrowly, and remember that is exactly the privilege Aegis exists to
gate.

## Option 4 — Reverse proxy + TLS (shared/team access)

Only do this with an admin password set. Terminate TLS at the proxy,
keep Aegis bound to localhost, and let the proxy be the only public
listener.

Caddy (automatic HTTPS):

```caddyfile
aegis.example.com {
    reverse_proxy 127.0.0.1:8787
}
```

nginx:

```nginx
server {
    listen 443 ssl;
    server_name aegis.example.com;
    # ssl_certificate / ssl_certificate_key …

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        # SSE: disable buffering for /api/events
        proxy_buffering off;
        proxy_read_timeout 1h;
    }
}
```

Rules that are not optional:

- **Admin password set** and long/random. The API can delete servers and
  policies and decide approvals; unauthenticated exposure hands an
  attacker your approval queue.
- **TLS everywhere** beyond localhost. The admin key travels in a header.
- **Firewall the Aegis port** so only the proxy can reach it.
- Consider proxy-level IP allow-listing or SSO in front for team use;
  Aegis itself is a single-admin-password tool, not multi-tenant RBAC.

## Data, backup, and restore

- **State is one SQLite file** (`dataPath`): servers, pins, policies,
  approvals, audit chain, scans.
- **Backup:** stop the server and copy the file, or use SQLite's online
  backup (`.backup`) against the live database. Copying a live file
  mid-write can capture a torn state.
- **Restore:** stop the server, replace the file, start, then
  `GET /api/audit/verify` — a valid chain proves the restored audit log
  was not edited after it was written.
- **Reset:** stop the server and move the database aside; a fresh file
  starts empty (dashboard empty states, then seed or register).
- **Exports are not backups.** JSON/SARIF/CSV reports are evidence and
  review artifacts; they do not restore pins/policies/approvals.

## Upgrades

1. Back up the database file.
2. Pull/build the new version (`npm run build`).
3. Restart the process (systemd `restart`, container recreate, or
   relaunch locally).
4. Check `GET /api/health`, open the dashboard, verify the audit chain.
5. Re-check pins for privileged servers after any MCP server upgrades —
   that is a rug-pull check, not an Aegis upgrade step, but the same
   maintenance window is a good habit.

## Health and monitoring

- `GET /api/health` — unauthenticated liveness (`ok`, `version`,
  `uptime`). Point uptime monitors here; it reveals nothing sensitive.
- `GET /api/stats` — counters (auth required when a password is set).
- `GET /api/events` — SSE heartbeat + audit events for live consumers;
  reconnect with backoff.
- Alert on: process down, audit chain invalid (check
  `/api/audit/verify` on a schedule), and pending approvals ageing —
  a stale queue means either an incident or approval fatigue.

## Security checklist

- [ ] Bound to `127.0.0.1`, or behind TLS reverse proxy + firewall
- [ ] Admin password set (long, random, stored in a password manager)
- [ ] Database file permissions restricted to the service user
- [ ] Backups running, restore tested, audit verify after restore
- [ ] Demo data removed before real servers are registered
- [ ] Policies deny shell/credentials by default (see `POLICY.md`)
- [ ] Pins recorded for every privileged server; re-checks scheduled
- [ ] Reports reviewed before sharing outside the team

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Dashboard loads, API 401 | Admin password set but key not entered in the dashboard |
| Port already in use | Another Aegis (or app) on the port; change `port` |
| Database locked / readonly | File permissions, or two processes sharing one file — run one instance per database |
| SSE disconnects behind nginx | `proxy_buffering off` and a long `proxy_read_timeout` |
| Proxy-spawned server fails | The service user cannot execute the server command or read its files |
| Chain invalid after restore | Restored a torn/edited copy; restore the verified backup |
