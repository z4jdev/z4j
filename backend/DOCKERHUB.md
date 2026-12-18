# z4j

**Open-source control plane for Python task infrastructure** - FastAPI backend + React dashboard in a single container.

One dashboard for every Python task engine: Celery, RQ, Dramatiq, Huey, arq, TaskIQ, APScheduler, or plain scripts. Self-hosted. Zero external dependencies in the default mode (bundled SQLite).

**Links**: [PyPI](https://pypi.org/project/z4j/) - [GitHub](https://github.com/z4jdev/z4j) - [Docs](https://z4j.dev/docs/) - [Website](https://z4j.dev)

---

## Quick start

Run with SQLite (bundled, zero-config):

```bash
docker run -d --name z4j -p 7700:7700 -v z4j-data:/data z4jdev/z4j
docker logs -f z4j
```

The container:

- Generates any missing packaged SQLite secrets on first boot and persists
  application signing, session signing, audit-chain signing, and metrics bearer
  credentials to `/data/secret.env` (survives restarts).
- Runs Alembic migrations to head.
- Prints a one-time setup URL in the logs: `http://localhost:7700/setup?token=...`

Open that URL, create the admin, and you land on the dashboard.

## Production: with PostgreSQL

For multi-admin, high-throughput, or compliance-grade deployments, use PostgreSQL. The same image switches mode based on `Z4J_DATABASE_URL`:

```bash
export Z4J_IMAGE="${Z4J_IMAGE:?set Z4J_IMAGE to z4jdev/z4j@sha256:<published-digest>}"
umask 077
Z4J_ENV_FILE="$(mktemp)"
trap 'rm -f "$Z4J_ENV_FILE"' EXIT
cat >"$Z4J_ENV_FILE" <<EOF
Z4J_DATABASE_URL=postgresql+asyncpg://user:pass@postgres-host:5432/z4j?sslmode=verify-full&sslrootcert=/run/secrets/postgres-ca.pem
Z4J_SECRET=$(openssl rand -hex 48)
Z4J_SESSION_SECRET=$(openssl rand -hex 48)
Z4J_AUDIT_CHAIN_SECRET=$(openssl rand -hex 48)
Z4J_PUBLIC_URL=https://z4j.example.com
Z4J_ALLOWED_HOSTS=["z4j.example.com"]
Z4J_ENVIRONMENT=production
EOF
docker run -d --name z4j \
  -p 7700:7700 \
  -v z4j-data:/data \
  -v /secure/path/postgres-ca.pem:/run/secrets/postgres-ca.pem:ro \
  --env-file "$Z4J_ENV_FILE" \
  "$Z4J_IMAGE"
```

Replace the example database credentials and CA path. `verify-full` encrypts
the connection and validates the PostgreSQL server certificate and hostname.
Use an immutable digest from the published multi-architecture manifest for
`Z4J_IMAGE` so a later tag move cannot change a production rollout.

PostgreSQL unlocks horizontal scale-out (`LISTEN/NOTIFY`-based registry fan-out) and range-partitioned events.

## Docker Compose (recommended)

The [z4jdev/z4j repo](https://github.com/z4jdev/z4j) ships ready-to-use compose files:

```bash
git clone https://github.com/z4jdev/z4j.git
cd z4j

# SQLite (evaluation / homelab):
docker compose up -d

# PostgreSQL (production). Create .env from the template, then set
# POSTGRES_PASSWORD, Z4J_SECRET, Z4J_SESSION_SECRET, Z4J_AUDIT_CHAIN_SECRET,
# Z4J_PUBLIC_URL and Z4J_ALLOWED_HOSTS in it; compose refuses to start
# without them:
cp .env.example .env
docker compose -f docker-compose.postgres.yml up -d

# Add Caddy auto-HTTPS on top of either (also set Z4J_DOMAIN and
# Z4J_ACME_EMAIL in .env):
docker compose -f docker-compose.yml -f docker-compose.caddy.yml up -d
```

## Environment variables

| Var | Default | Purpose |
|---|---|---|
| `Z4J_DATABASE_URL` | (unset = bundled SQLite) | `postgresql+asyncpg://...` for Postgres mode |
| `Z4J_SECRET` | auto-generated in SQLite mode; required with PostgreSQL | HMAC signing key (>= 32 bytes) |
| `Z4J_SESSION_SECRET` | auto-generated in SQLite mode; required with PostgreSQL | Session cookie signing key (>= 32 bytes) |
| `Z4J_AUDIT_CHAIN_SECRET` | auto-generated in SQLite mode; required with PostgreSQL outside dev | Independent audit-chain signing key (>= 32 bytes) |
| `Z4J_BIND_PORT` | `7700` | ASGI port |
| `Z4J_PUBLIC_URL` | `http://localhost:7700` | Used to build setup + password-reset links |
| `Z4J_ENVIRONMENT` | `production` | Set to `dev` to relax host-header + HTTPS checks |
| `Z4J_ALLOWED_HOSTS` | `["localhost","127.0.0.1"]` | JSON array of allowed Host headers; set your public hostname for any non-loopback access |
| `Z4J_BOOTSTRAP_ADMIN_EMAIL` + `_PASSWORD` | (unset) | If both set on empty DB, skip the setup-URL step and provision the admin directly |
| `Z4J_EVENT_RETENTION_DAYS` | `30` | How long raw events live |
| `Z4J_AUDIT_RETENTION_DAYS` | `90` | Audit-log row lifetime |
| `Z4J_METRICS_ENABLED` | `true` | Expose Prometheus `/metrics` |

Full reference (30+ additional tunables for rate limits, Argon2 cost, CORS, session cookies, etc.): <https://z4j.dev/docs/>.

## Volumes

| Path | Purpose |
|---|---|
| `/data` | SQLite DB + persisted boot-time secrets. Mount a named volume in production. |

## What's inside

- **Backend**: FastAPI + SQLAlchemy 2.0 async (Python 3.14-slim-trixie base image)
- **Dashboard**: React 19 + TanStack Router + Tailwind CSS 4 (Vite single-page app), served from the same process at `/`
- **Migrations**: Alembic, auto-applied on first boot, bundled inside the image
- **Database**: SQLite (via `aiosqlite`) bundled by default; PostgreSQL 18 supported via `Z4J_DATABASE_URL`

## Platform support

Native multi-arch: `linux/amd64` + `linux/arm64`. The same image manifest serves both, built on native GitHub runners (no QEMU emulation).

## Tags

- `z4jdev/z4j:<version>` - version-pinned release
- `z4jdev/z4j@sha256:<digest>` - immutable, recommended for production
- `z4jdev/z4j:latest` - always-current, convenient for evaluation

## License

AGPL-3.0-or-later. Commercial license available (`licensing@z4j.com`).

The **z4j** image (this control plane) is AGPL. All **agent packages** (`z4j-core`, `z4j-celery`, `z4j-django`, `z4j-rq`, etc. - the client libraries your application embeds) are Apache 2.0 and do **not** subject your application to the AGPL.

## Related

- [`pip install z4j`](https://pypi.org/project/z4j/) - PyPI distribution (same content, for Python-native installs; AGPL)
- [github.com/z4jdev](https://github.com/z4jdev) - public repos for z4j and its packages
