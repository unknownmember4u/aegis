# AEGIS Development Guide

## Prerequisites

Verify required tooling with:

```bash
make check-tools
```

Required tools:

- Go `1.27.4` (matching `go.mod`)
- Docker + Docker Compose v2
- Goose `v3.30.2` (`$(go env GOPATH)/bin/goose`)
- `protoc` + `protoc-gen-go` + `protoc-gen-go-grpc`
- `git`

To install the Go CLI tools at pinned versions:

```bash
go install github.com/pressly/goose/v3/cmd/goose@v3.30.2
go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.6
go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.5.1
```

## Local Environment Configuration

1. Copy `.env.example` to `.env` with restrictive permissions (`umask 077`, `chmod 600 .env`).
2. Populate strong distinct passwords for `AEGIS_DB_PASSWORD` (migration owner `aegis`) and `AEGIS_APP_DB_PASSWORD` (runtime role `aegis_app`).
3. Never commit `.env` or print credentials in logs or terminal output.

## Database Setup and Roles

Start the local PostgreSQL 18 container (bound to `127.0.0.1:5432`):

```bash
make dev-up
```

If initializing a fresh database for the first time, create the non-owner runtime role `aegis_app` as `aegis` before applying `00002_audit_foundation.sql`:

```sql
CREATE ROLE aegis_app LOGIN PASSWORD '<AEGIS_APP_DB_PASSWORD>';
```

### Migration Ownership vs. Runtime Role

- **`aegis` (migration owner):** Used exclusively by `make migrate-up`, `make migrate-status`, and `make migrate-version`. Never used by the running control plane.
- **`aegis_app` (runtime role):** Used by `cmd/controlplane` and `make audit-verify`. `internal/config` enforces that `AEGIS_DATABASE_URL` connects as `aegis_app` and rejects `aegis`.

Apply pending forward-only migrations:

```bash
make migrate-status
make migrate-up
```

## Building and Running

Build all Go executables (`controlplane`, `scout`, `aegisctl`):

```bash
make build
```

Run the control plane (after exporting `.env` or setting `AEGIS_DATABASE_URL` with `aegis_app`):

```bash
set -a && . ./.env && set +a
AEGIS_DATABASE_URL="postgres://aegis_app:${AEGIS_APP_DB_PASSWORD}@127.0.0.1:5432/aegis?sslmode=disable" \
  go run ./cmd/controlplane
```

Check CLI commands:

```bash
go run ./cmd/aegisctl version
go run ./cmd/aegisctl health
make audit-verify
```

## Contracts and Code Generation

- **OpenAPI 3.1 (`api/openapi.yaml`):** Validate with `make api-validate`.
- **Protocol Buffers (`proto/aegis/v1/*.proto`):** Regenerate Go bindings into `internal/pb/aegis/v1` with `make proto`.

