# AEGIS Development Guide

This guide covers end-to-end local setup on Linux from a fresh clone, including
PostgreSQL 18 initialization, role separation, forward-only migrations, building,
testing, and running the P0 control plane.

## 1. Prerequisites

Verify required tooling:

```bash
make check-tools
```

Required tools:

- Go `1.27.4` (matching `go.mod`)
- Docker + Docker Compose v2
- Goose `v3.30.2` (`$(go env GOPATH)/bin/goose`)
- `protoc`, `protoc-gen-go`, `protoc-gen-go-grpc`
- `openssl`, `git`

Install the pinned Go CLI tools if missing:

```bash
go install github.com/pressly/goose/v3/cmd/goose@v3.30.2
go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.6
go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.5.1
```

## 2. Generate Local Environment Configuration (`.env`)

Never commit `.env`, copy real credentials into source files, or print `.env`
contents in terminal output or logs. Reference [`.env.example`](../.env.example)
for the complete list of supported variables.

Generate a fresh `.env` with `0600` permissions and distinct random 256-bit
passwords for the migration owner (`aegis`) and runtime role (`aegis_app`):

```bash
umask 077
if [ ! -e .env ]; then
  AEGIS_DB_PW="$(openssl rand -hex 32)"
  AEGIS_APP_PW="$(openssl rand -hex 32)"
  cat > .env <<EOF
AEGIS_DB_PASSWORD=${AEGIS_DB_PW}
AEGIS_APP_DB_PASSWORD=${AEGIS_APP_PW}
AEGIS_ENV=development
AEGIS_HTTP_ADDR=127.0.0.1:8080
AEGIS_DATABASE_URL=postgres://aegis_app:${AEGIS_APP_PW}@127.0.0.1:5432/aegis?sslmode=disable
AEGIS_LOG_LEVEL=info
AEGIS_SHUTDOWN_TIMEOUT=10s
AEGIS_VERSION=0.1.0-dev
AEGIS_DB_MAX_OPEN_CONNS=10
AEGIS_DB_MAX_IDLE_CONNS=5
AEGIS_DB_CONN_MAX_LIFETIME=30m
EOF
  unset AEGIS_DB_PW AEGIS_APP_PW
  chmod 600 .env
  echo "Created .env with 0600 permissions"
else
  echo ".env already exists; leaving unchanged"
fi
```

## 3. Fresh PostgreSQL 18 Initialization Order

On a fresh PostgreSQL volume, follow this exact sequence so database roles,
schema ownership, and audit protections are established cleanly:

### Step 3.1: Start PostgreSQL 18

Start the local Compose service (bound strictly to `127.0.0.1:5432`):

```bash
make dev-up
```

*(If your Linux user is not in the `docker` group, run
`sudo docker compose --env-file .env -f deploy/compose/compose.yaml up -d --wait`.)*

On first boot, Docker Compose initializes:

- Database: `aegis`
- Migration owner / superuser role: `aegis` (password `AEGIS_DB_PASSWORD`)

### Step 3.2: Create and Harden the `aegis_app` Runtime Role (Before Migrations)

`aegis_app` **must** exist before running `make migrate-up` because
`migrations/00002_audit_foundation.sql` and
`migrations/00003_runtime_audit_read_and_grants.sql` grant runtime privileges to
`aegis_app`.

Run the following block without printing passwords or passing secrets as `psql`
CLI arguments (PostgreSQL 18 `psql` reads `AEGIS_APP_DB_PASSWORD` via
`\getenv`):

```bash
set -a && . ./.env && set +a
docker compose --env-file .env -f deploy/compose/compose.yaml exec -T \
  -e PGPASSWORD="$AEGIS_DB_PASSWORD" \
  -e AEGIS_APP_DB_PASSWORD="$AEGIS_APP_DB_PASSWORD" \
  postgres psql -h 127.0.0.1 -U aegis -d aegis -v ON_ERROR_STOP=1 <<'SQL'
\getenv app_pw AEGIS_APP_DB_PASSWORD
SELECT format(
    'CREATE ROLE aegis_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION PASSWORD %L',
    :'app_pw'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aegis_app')
\gexec

REVOKE CREATE, TEMP ON DATABASE aegis FROM PUBLIC, aegis_app;
REVOKE CREATE ON SCHEMA public FROM PUBLIC, aegis_app;
GRANT USAGE ON SCHEMA public TO aegis_app;
SQL
unset AEGIS_DB_PASSWORD AEGIS_APP_DB_PASSWORD AEGIS_DATABASE_URL
```

*(Use `sudo docker compose ...` if your user requires `sudo` for Docker.)*

### Step 3.3: Validate and Apply Migrations (as `aegis` Owner)

`make migrate-*` targets connect as the `aegis` owner role. The runtime
`aegis_app` role has no DDL or migration privileges and cannot read or modify
`goose_db_version`.

```bash
goose -dir migrations validate
make migrate-up
make migrate-status
make migrate-version
```

Expected version after applying all P0 migrations: `3` (`00001_foundation.sql`,
`00002_audit_foundation.sql`, `00003_runtime_audit_read_and_grants.sql`).

### Step 3.4: Verify Runtime Audit Integrity (as `aegis_app`)

```bash
make audit-verify
```

On a freshly initialized empty database, `audit-verify` connects as `aegis_app`
(read-only) and reports:

- `"valid": true`
- `"total_entries": 0`
- `"chain_head_present": true`
- `"chain_head_valid": true`

## 4. Role Separation Summary

- **`aegis` (migration owner):** Used only by `make migrate-up`,
  `make migrate-status`, `make migrate-version`, and isolated test database setup.
- **`aegis_app` (runtime role):** Used by `cmd/controlplane` and
  `make audit-verify`. `internal/config` refuses to start `controlplane` if
  `AEGIS_DATABASE_URL` uses `aegis` or any role other than `aegis_app`.

## 5. Building, Testing, and Running

Run core local validation and build all Go executables (`controlplane`,
`scout`, `aegisctl`):

```bash
make check
make build
```

Run isolated PostgreSQL integration tests (creates and drops a disposable
`aegis_test` database without altering `aegis`):

```bash
make test-integration
```

Start the P0 control plane (enforced loopback-only HTTP bind `127.0.0.1:8080`,
development-only unauthenticated routes until Phase 1 auth/RBAC):

```bash
set -a && . ./.env && set +a
go run ./cmd/controlplane
```

In another terminal, inspect CLI and HTTP endpoints:

```bash
go run ./cmd/aegisctl version
go run ./cmd/aegisctl health
curl -s http://127.0.0.1:8080/health/live
curl -s http://127.0.0.1:8080/health/ready
curl -s http://127.0.0.1:8080/api/v1/audit/verify
```

Stop the local PostgreSQL container (preserves the `aegis_postgres_data`
volume):

```bash
make dev-down
```

## 6. Contracts and Code Generation

- **OpenAPI 3.1 (`api/openapi.yaml`):** Validate with `make api-validate`.
- **Protocol Buffers (`proto/aegis/v1/*.proto`):** Regenerate Go bindings into
  `internal/pb/aegis/v1` with `make proto`.
