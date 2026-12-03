# ADR-004: Database Migrations with Goose

- Status: Accepted
- Date: 2026-12-03

## Context

AEGIS uses PostgreSQL as its primary persistent database.
Its schema will evolve as infrastructure discovery,
incident management, governance, recovery, and auditing
modules are implemented.

Schema changes must be version-controlled, repeatable,
reviewable, and consistent across development and deployment
environments.

## Decision

Use Goose v3.30.2 as the database migration tool.

Migration files will use SQL and reside in the root
migrations/ directory.

Goose will initially be used through its CLI.

## Migration Rules

1. Every schema change must have a versioned migration.
2. Migration files must be committed to Git.
3. Migrations must be reviewed before execution.
4. Destructive migrations require explicit review and backup.
5. Production migrations must follow deployment safeguards.
6. Applied migrations must not be silently modified.
7. Migration execution must be observable and auditable.

## Consequences

- Schema changes are reproducible.
- Migration history is tracked in PostgreSQL.
- Developers can apply pending migrations consistently.
- Goose becomes an additional development tool dependency.
- Rollbacks require careful consideration because database
  changes may involve irreversible data loss.

## Alternatives Considered

- Manual SQL execution.
- golang-migrate.
- Atlas.

Goose was selected for its straightforward SQL-first workflow
and integration with the Go ecosystem.

## Revisit Conditions

Reconsider this decision only if migration requirements
materially change or Goose no longer meets AEGIS requirements.
