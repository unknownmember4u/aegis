# ADR-005: P0 API Contracts and Read-Only Audit Chain-Head View

- **Status:** Accepted
- **Date:** 2026-12-04
- **Decision owners:** AEGIS project

## Context

In P0, AEGIS must:

1. Expose an HTTP REST API (`api/openapi.yaml`) and Scout gRPC contracts (`proto/aegis/v1/*.proto`).
2. Allow the control plane (`GET /api/v1/audit/verify`) and CLI verifier (`audit.VerifyChain`) to verify audit hash-chain completeness and chain-head consistency while connected as the least-privilege runtime role `aegis_app`.
3. Preserve `REVOKE ALL ON TABLE audit_chain_heads FROM PUBLIC, aegis_app;` from `00002_audit_foundation.sql` so the runtime role never gains direct privileges on `audit_chain_heads`.

## Decision

1. **HTTP Routing with Go Standard Library:** Use Go's `net/http.ServeMux` (method + path patterns) and typed middleware in `internal/api` instead of adding third-party web framework dependencies.
2. **Generated Protobuf Storage:** Place `.proto` contracts under `proto/aegis/v1/` and generate Go bindings into `internal/pb/aegis/v1/` via `make proto`.
3. **Read-Only Chain-Head View:** In `migrations/00003_runtime_audit_read_and_grants.sql`, expose `audit_chain_head_status` as a read-only view owned by `aegis`, granting `SELECT` only to `aegis_app` while keeping zero direct privileges on `audit_chain_heads`.

## Consequences

### Positive

- Zero external HTTP router dependency; smaller binary and dependency surface.
- `aegis_app` remains unable to insert, update, delete, or read `audit_chain_heads` directly.
- Both `aegis` and `aegis_app` can execute `audit.VerifyChain` consistently via `audit_chain_head_status`.

### Negative

- Authentication and RBAC middleware are deferred to Phase 1; P0 `/api/v1/*` routes must be explicitly marked development-only and kept bound to `127.0.0.1`.

