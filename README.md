# AEGIS

**Autonomous Engineering & Governance Infrastructure System**

AEGIS is a local-first infrastructure intelligence and governed recovery
platform. It is designed to discover infrastructure, understand dependencies,
investigate incidents, simulate operational impact, and execute approved,
verifiable recovery actions.

## Project Status

AEGIS is under active development.

The initial development scope is:
- Linux hosts
- Docker containers
- PostgreSQL-backed infrastructure inventory
- Governed and auditable recovery workflows

Kubernetes support and optional AI-assisted investigation are planned for
later development phases.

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

- **Control plane and agents:** Go
- **AI service:** Python
- **Web console:** React and TypeScript
- **Database:** PostgreSQL
- **Agent communication:** gRPC and Protocol Buffers
- **Web API:** REST and OpenAPI
- **Policy engine:** CEL
- **AI integration:** Gemini API, optional

## Repository Structure

```text
cmd/             Application entry points
internal/        Private Go application modules
proto/           Versioned agent communication contracts
brain/           Python AI service
console/         React and TypeScript frontend
deploy/          Local deployment configurations
migrations/      Database migrations
api/             OpenAPI specifications
test/            Automated test suites and fixtures
docs/adr/        Architecture Decision Records
```

## Development

Development is performed locally. The project is designed to work without
paid cloud infrastructure.

Build, test, deployment and contribution instructions will be documented
as their corresponding components are implemented.

## Security

AEGIS is designed around least privilege, explicit authorization,
registered operations, policy enforcement, auditability and independent
verification.

AI-generated suggestions are advisory and must pass the same governance
controls as other proposed operations.

## License

License selection is pending.

