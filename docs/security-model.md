# AEGIS Security Model (P0 Foundation)

## Implemented P0 Security Controls

1. **Database Role Separation**
   - `aegis` owns the database schema and runs Goose migrations only.
   - `aegis_app` is the runtime control-plane role. `internal/config` refuses to start `controlplane` if `AEGIS_DATABASE_URL` uses the `aegis` owner role.
   - `aegis_app` has `SELECT, INSERT` only on `audit_entries` (plus `BEFORE UPDATE OR DELETE` immutability trigger protection), zero privileges on `audit_chain_heads`, `SELECT` only on `audit_chain_head_status`, and no `CREATE` privilege on schema `public`.
2. **Secret Handling**
   - `.env` is ignored by `.gitignore` and restricted to `0600`.
   - `ControlPlaneConfig` implements `slog.LogValuer` and uses `config.RedactDatabaseURL` so database passwords are masked before logging.
   - `sessions` and `enrolment_tokens` schemas store only 32-byte SHA-256 `token_hash` values; raw tokens are never persisted.
3. **Fail-Closed Audit Recording**
   - `POST /api/v1/environments` inserts into `environments` and appends an `environment.created` record to `audit_entries` inside the same transaction. If audit recording fails, the entire transaction rolls back.
4. **Loopback-Only HTTP Binding (P0 Enforcement)**
   - `internal/config` validates `AEGIS_HTTP_ADDR` with `ValidateHTTPBindAddr` at startup and permits only literal loopback IP addresses (for example `127.0.0.1:8080` or `[::1]:8080`).
   - Wildcard (`0.0.0.0:8080`, `[::]:8080`, `:8080`), LAN, public IP, and hostname-based (`localhost:8080`) bind addresses are rejected until authentication and RBAC are implemented.
5. **No Arbitrary Execution Surfaces**
   - `cmd/scout` exposes no shell execution or arbitrary remote execution capability.
   - `proto/aegis/v1` explicitly reserves/forbids arbitrary shell command fields and defines outbound-only Scout communication (`ControlPlaneService.Connect`).
   - HTTP API uses strict JSON decoding (`DisallowUnknownFields`), `http.MaxBytesReader` body limits, request timeouts, and parameterized SQL queries.

## Known P0 Limitations (Explicit)

- **No active authentication/RBAC middleware yet:** All `/api/v1/*` routes in P0 are unauthenticated and marked **development-only** (`X-AEGIS-Dev-Mode: unauthenticated-p0-development-only` response header and `x-development-only: true` in `api/openapi.yaml`). Startup config enforces literal loopback-only HTTP binding (`127.0.0.1` / `[::1]`) until Phase 1 session auth and environment-scoped RBAC (`viewer`, `operator`, `approver`, `admin`) are implemented.
- **No mTLS/gRPC server transport yet:** `proto/aegis/v1` contracts are defined and generated, while live gRPC mTLS listener/client wiring belongs to Phase 1 Scout enrolment.
- **No policy engine, recovery executor, or AI service active yet:** Guardian (CEL), Recovery, Verifier, and Brain (optional Gemini API) are not implemented in P0.

