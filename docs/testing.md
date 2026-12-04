# AEGIS Testing Guide

## Test Categories

AEGIS separates fast unit tests from PostgreSQL integration tests:

| Suite | Command | Scope | Database Required |
|---|---|---|---|
| Unit tests | `make test` / `make test-unit` | Config (including loopback HTTP binding and secret redaction), API handlers, OpenAPI contract, audit verifier topology, CLI, Scout lifecycle | No |
| Integration tests | `make test-integration` | Fresh migrations (`00001`–`00003`), `aegis_app` runtime permission boundaries, environment/audit transaction flow, all 12 audit verifier scenarios | Yes (isolated `aegis_test` DB) |
| Full local gate | `make check` | `fmt`, `lint` (`gofmt -l` + `go vet`), unit tests, `go build ./cmd/...`, OpenAPI validation, Goose migration validation | No |

## Isolation Guarantees

Integration tests in `test/integration/` use the `//go:build integration` build tag:

1. They connect via `AEGIS_TEST_ADMIN_URL` (or `AEGIS_DB_PASSWORD` from `.env`) strictly to create and drop a dedicated disposable database named **`aegis_test`**.
2. They apply all files in `migrations/` (`00001`–`00003`) to `aegis_test`.
3. They never modify, truncate, or corrupt the development `aegis` database or its audit chain.
4. Deliberate corruption scenarios (tampered payloads, invalid hashes, broken predecessors, duplicate branches, missing/wrong chain heads) run only inside `aegis_test`.

## Running Integration Tests Locally

With PostgreSQL running (`make dev-up`) and `aegis_app` initialized (see [Development Guide](development.md)):

```bash
make test-integration
```

Or explicitly via environment variables (used in CI):

```bash
AEGIS_TEST_ADMIN_URL="postgres://aegis:<owner-pass>@127.0.0.1:5432/aegis?sslmode=disable" \
AEGIS_TEST_APP_URL="postgres://aegis_app:<app-pass>@127.0.0.1:5432/aegis?sslmode=disable" \
  go test -v -tags=integration ./test/integration/...
```

## Validating Fresh Database Initialization Without Resetting Dev State

To verify a completely fresh database initialization without touching the
existing `aegis` database or `aegis_postgres_data` volume, use a separate
disposable database or a separate Compose project name (`-p aegis-fresh-test`) on
an ephemeral port/volume and tear it down with `down -v` afterward.

## CI Pipeline

`.github/workflows/ci.yml` runs two jobs on push and pull request to `main`:

1. `validate-and-test`: `gofmt`, `go vet`, `make proto` + `go vet ./internal/pb/...`, `goose -dir migrations validate`, OpenAPI validation, unit tests, and `go build ./cmd/...`.
2. `postgres-integration`: boots a temporary `postgres:18-alpine` service container, creates the non-owner `aegis_app` role, applies all migrations with Goose, verifies `goose status`, and runs `go test -v -tags=integration ./test/integration/...`.
