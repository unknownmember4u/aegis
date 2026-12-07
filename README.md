# AEGIS

**Autonomous Engineering & Governance Infrastructure System**

AEGIS is a local-first infrastructure intelligence and governed recovery
platform. It is designed to discover infrastructure, understand dependencies,
investigate incidents, simulate operational impact, and execute approved,
verifiable recovery actions.

## Project Status

AEGIS is currently in its **P0 Foundation** stage:

- **Implemented in P0:**
  - Go modular-monolith control plane (`cmd/controlplane`) with HTTP health probes (`/health/live`, `/health/ready`), version metadata, environment CRUD (development-only unauthenticated routes), and read-only audit listing/verification.
  - Minimal Scout agent lifecycle entrypoint (`cmd/scout`) with outbound-only design and zero arbitrary shell execution.
  - Operator CLI (`cmd/aegisctl`) with `version`, `health`, and read-only `audit verify`.
  - PostgreSQL 18 schema (`00001_foundation.sql`, `00002_audit_foundation.sql`, `00003_runtime_audit_read_and_grants.sql`) with owner (`aegis`) vs. runtime (`aegis_app`) role separation and SHA-256 hash-chained `audit_entries`.
  - Independent read-only audit chain verifier (`internal/audit`).
  - OpenAPI 3.1 contract (`api/openapi.yaml`) and Protocol Buffer v1 contracts (`proto/aegis/v1/*.proto` + generated Go types in `internal/pb/aegis/v1`).
  - Unit tests, isolated PostgreSQL integration tests, and GitHub Actions CI.
- **Not yet implemented (planned in later phases):**
  - Production authentication/session enforcement and RBAC middleware.
  - Scout discovery & live gRPC streaming handlers (Atlas inventory & dependency graph).
  - Incident Engine, Simulator, Guardian CEL policy engine, Recovery, and Verifier workflows.
  - React + TypeScript Console and optional Python Brain (Gemini API) advisory service.
  - Kubernetes support.

### Console concept mockups

The Console is planned for a later phase. These light-theme portfolio concepts illustrate its intended infrastructure, incident investigation, and governed change-impact workflows; they are not screenshots of an implemented interface.

<table>
  <tr>
    <td align="center"><img src="https://github.com/user-attachments/assets/283179b0-f88c-41e5-8027-8953f2e31e29" alt="AEGIS infrastructure overview concept" width="320"></td>
    <td align="center"><img src="https://github.com/user-attachments/assets/edf6e4f3-8b1b-4687-b6de-416572bb0ca8" alt="AEGIS incident investigation concept" width="320"></td>
    <td align="center"><img src="https://github.com/user-attachments/assets/3a8968f3-88b9-4555-b538-b6952b458ba1" alt="AEGIS change impact and governance concept" width="320"></td>
  </tr>
  <tr>
    <th>Infrastructure overview</th>
    <th>Incident investigation</th>
    <th>Change impact and governance</th>
  </tr>
</table>

## Design Principles

- Local-first operation and zero mandatory cloud infrastructure.
- Modular monolith architecture for the control plane.
- Outbound-only communication from monitored agents.
- Explicitly registered actions instead of arbitrary shell execution.
- Deny-by-default security policies.
- Human approval for governed operations.
- Independently verified recovery outcomes.
- Append-only, tamper-evident audit records.
- Optional AI assistance that cannot directly execute operations.

## Architecture

| Component | Responsibility |
|---|---|
| Control Plane | Central API, orchestration and application lifecycle |
| Scout | Linux host and container discovery |
| Atlas | Infrastructure inventory and dependency graph |
| Incident Engine | Incident detection and correlation |
| Simulator | Failure and change impact analysis |
| Guardian | Policy evaluation, risk and approvals |
| Recovery | Governed action execution and reconciliation |
| Verifier | Independent recovery verification |
| Audit | Tamper-evident operational history |
| Brain | Optional AI-assisted investigation |
| Console | Web-based operational interface |

## Technology Stack

- **Control plane and agents:** Go (`1.27.4`)
- **AI service (planned):** Python
- **Web console (planned):** React and TypeScript
- **Database:** PostgreSQL 18 (`pgx/v5`, Goose SQL migrations)
- **Agent communication:** gRPC and Protocol Buffers (`proto/aegis/v1`)
- **Web API:** REST and OpenAPI 3.1 (`api/openapi.yaml`)

## Repository Structure

```text
cmd/
  controlplane/  Control plane HTTP server entrypoint
  scout/         Scout agent entrypoint
  aegisctl/      Operator CLI entrypoint
internal/
  api/           REST router, middleware, and OpenAPI contract test
  audit/         Independent read-only audit hash-chain verifier
  config/        Environment configuration loading, validation, and redaction
  pb/            Generated Go Protocol Buffer and gRPC code
  store/         PostgreSQL connection pool, transactions, and queries
proto/           Versioned agent communication contracts (aegis/v1)
migrations/      Forward-only Goose SQL migrations
api/             OpenAPI 3.1 specification (openapi.yaml)
deploy/          Local Docker Compose configuration
test/            Isolated PostgreSQL integration tests and fixtures
docs/            Database design, guides, and ADRs
.github/         GitHub Actions CI workflow
```

## Development

See the documentation guides for full setup and workflow instructions:

- [Development Guide](docs/development.md) — Exact fresh PostgreSQL 18 initialization sequence, role setup, migrations, protobuf generation, and running binaries.
- [Testing Guide](docs/testing.md) — Unit tests, isolated PostgreSQL integration tests, and CI checks.
- [Database Design](docs/database-design.md) — Logical schema, roles, partitioning, and migration conventions.
- [Security Model](docs/security-model.md) — Role separation, loopback-only P0 HTTP binding, secret handling, and current P0 limitations.
- [Audit Integrity](docs/audit-integrity.md) — SHA-256 hash chaining, trust boundary, and independent verification.

Fresh local setup and verification sequence (after creating `.env` per [Development Guide](docs/development.md)):

```bash
make check-tools
make dev-up
# Create & harden the non-owner aegis_app role before applying migrations (see docs/development.md)
make migrate-up
make migrate-status
make check
make build
make test-integration
make audit-verify
```

Note: In P0, `cmd/controlplane` enforces literal loopback-only HTTP binding (`127.0.0.1` / `[::1]`) because authentication and RBAC middleware belong to Phase 1.

## Security

AEGIS is designed around least privilege, explicit authorization,
registered operations, policy enforcement, auditability and independent
verification. See [Security Model](docs/security-model.md) for active controls
and explicit P0 development-only limitations.

## License

License selection is pending.
