# AEGIS Database Design

- **Status:** Accepted
- **Date:** 2026-12-03
- **Database Engine:** PostgreSQL 18
- **Migration Tool:** Goose v3.30.2 (forward-only SQL migrations)

This document freezes the logical data model, PostgreSQL-specific constraints,
role separation, partitioning strategy, and staged implementation sequence
before SQL migrations are written.

---

## 1. Database Architecture and Design Principles

AEGIS uses a single persistent **PostgreSQL 18** database supporting a modular
monolith control plane (see [ADR-001](adr/001-modular-monolith.md) and
[ADR-002](adr/002-postgresql-storage-and-queue.md)). No separate message broker
is used in the initial architecture.

### PRD Requirements vs. Implementation Decisions

| Area | Source | Frozen Decision |
|---|---|---|
| Primary store & job queue | PRD / ADR-002 | PostgreSQL 18 for state, inventory graph, and `SKIP LOCKED` jobs |
| Environment-scoped RBAC | PRD | Per-environment roles: `viewer`, `operator`, `approver`, `admin` |
| Resource uniqueness | PRD | `UNIQUE (environment_id, kind, external_key)` |
| Dependency edges | PRD | Edge type, discovery source, confidence, and last-seen timestamp |
| Action idempotency | PRD | `UNIQUE (idempotency_key)` on `recovery_actions` |
| Approval binding | PRD | Approvals bound to `action_hash` and target state |
| Execution token replay protection | PRD | `UNIQUE (jti)` on `execution_tokens` |
| Audit immutability | PRD | App runtime role has `INSERT`/`SELECT` only on `audit_entries` |
| Event partitioning & retention | PRD | Daily partitions on `events`; configurable 7d / 90d / 1y retention |
| Migration direction | PRD / ADR-004 | Numbered forward-only Goose SQL migrations |
| Primary keys | Implementation | PostgreSQL 18 native `uuidv7()` defaults |
| Timestamps | Implementation | `TIMESTAMPTZ` stored in UTC |
| Structured payloads | Implementation | `JSONB` |
| User email uniqueness | Implementation | Case-insensitive unique index on `LOWER(email)` |
| Credential storage | Implementation | Store cryptographic token hashes, never raw tokens |

---

## 2. The Six Database Domains

1. **Identity and Access Management** — Users, environments, environment-scoped
   memberships, authenticated user sessions, and one-time Scout enrolment tokens.
2. **Discovery and Topology (Atlas)** — Registered Scout agents, discovered
   infrastructure resources, historical observations, and directed dependency
   edges.
3. **Events and Incidents** — Time-partitioned raw events, correlated incidents,
   incident-to-event links, supporting evidence, and investigation hypotheses.
4. **Governance and Recovery** — Explicitly registered action definitions,
   versioned policies, proposed/executed recovery actions, human approvals,
   signed one-time execution tokens, and independent verification results.
5. **Audit** — Append-only, hash-chained security and operational history with
   serialized chain-head updates.
6. **Background Processing** — Persistent PostgreSQL job queue coordinated via
   `SELECT ... FOR UPDATE SKIP LOCKED`.

---

## 3. Entity Definitions and Relationships

### A. Identity and Access Management

| Entity | Purpose | Key Columns & Relationships |
|---|---|---|
| `users` | Registered AEGIS operators and administrators | `id` (PK), `email`, `password_hash`, `status`, `created_at`, `updated_at` |
| `environments` | Isolated infrastructure scopes (e.g., dev, staging, prod) | `id` (PK), `name`, `type`, `status`, `created_at`, `updated_at` |
| `environment_memberships` | Environment-scoped user roles | `id` (PK), `user_id` -> `users(id)`, `environment_id` -> `environments(id)`, `role`, `created_at` |
| `sessions` | Authenticated user sessions | `id` (PK), `user_id` -> `users(id)`, `token_hash`, `expires_at`, `revoked_at`, `created_at` |
| `enrolment_tokens` | One-time Scout agent registration credentials | `id` (PK), `environment_id` -> `environments(id)`, `created_by` -> `users(id)`, `token_hash`, `expires_at`, `used_at`, `created_at` |

> **Naming convention:** Table name `enrolment_tokens` is frozen for schema,
> Go code, and API contracts to avoid mixed spelling across layers.

### B. Discovery and Topology (Atlas)

| Entity | Purpose | Key Columns & Relationships |
|---|---|---|
| `agents` | Registered Scout installations on monitored Linux hosts | `id` (PK), `environment_id` -> `environments(id)`, `hostname`, `status`, `last_seen_at`, `metadata`, `created_at` |
| `resources` | Discovered infrastructure objects (hosts, containers, images, networks, volumes) | `id` (PK), `environment_id` -> `environments(id)`, `agent_id` -> `agents(id)`, `kind`, `external_key`, `name`, `status`, `metadata`, `last_seen_at` |
| `resource_observations` | Historical discovery snapshots per resource | `id` (PK), `resource_id` -> `resources(id)`, `agent_id` -> `agents(id)`, `observed_at`, `metadata` |
| `resource_edges` | Directed dependencies between resources | `id` (PK), `environment_id` -> `environments(id)`, `source_id` -> `resources(id)`, `target_id` -> `resources(id)`, `edge_type`, `source`, `confidence`, `last_seen_at` |

### C. Events and Incidents

| Entity | Purpose | Key Columns & Relationships |
|---|---|---|
| `events` | Raw infrastructure events (partitioned daily by `occurred_at`) | `id`, `occurred_at`, `environment_id` -> `environments(id)`, `resource_id` -> `resources(id)`, `event_type`, `dedup_key`, `payload` |
| `incidents` | Correlated operational problems | `id` (PK), `environment_id` -> `environments(id)`, `title`, `severity`, `status`, `opened_at`, `resolved_at` |
| `incident_events` | Many-to-many correlation between incidents and raw events | `incident_id` -> `incidents(id)`, `event_id`, `event_occurred_at` (composite FK -> `events(id, occurred_at)`), `linked_at` |
| `incident_evidence` | Structured evidence records attached to an incident | `id` (PK), `incident_id` -> `incidents(id)`, `evidence_type`, `payload`, `collected_at` |
| `incident_hypotheses` | Ranked root-cause hypotheses (rule-based or advisory AI) | `id` (PK), `incident_id` -> `incidents(id)`, `description`, `confidence`, `status`, `created_at` |

### D. Governance and Recovery

| Entity | Purpose | Key Columns & Relationships |
|---|---|---|
| `action_registry` | Explicitly registered, versioned recovery operations | `id` (PK), `action_type`, `version`, `param_schema`, `risk_level`, `enabled`, `created_at` |
| `policies` | Versioned governance rules evaluated by Guardian | `id` (PK), `environment_id` -> `environments(id)`, `version`, `rules`, `active`, `created_at` |
| `recovery_actions` | Proposed, approved, executing, and completed actions | `id` (PK), `environment_id` -> `environments(id)`, `incident_id` -> `incidents(id)` (nullable), `resource_id` -> `resources(id)`, `action_registry_id` -> `action_registry(id)`, `idempotency_key`, `action_hash`, `params`, `status`, `created_at` |
| `approvals` | Human approval/rejection decisions bound to `action_hash` | `id` (PK), `action_id` -> `recovery_actions(id)`, `approver_id` -> `users(id)`, `action_hash`, `decision`, `comment`, `decided_at` |
| `execution_tokens` | One-time signed execution authorization records | `id` (PK), `jti`, `action_id` -> `recovery_actions(id)`, `expires_at`, `used_at`, `created_at` |
| `verification_results` | Independent Verifier outcome checks | `id` (PK), `action_id` -> `recovery_actions(id)`, `result`, `details`, `checked_at` |

### E. Audit

| Entity | Purpose | Key Columns & Relationships |
|---|---|---|
| `audit_chain_head` | Single-row serialization anchor for concurrent hash-chain inserts | `id` (PK, fixed singleton), `last_seq`, `last_hash`, `updated_at` |
| `audit_entries` | Append-only, hash-chained security and operational log | `id` (PK), `seq` (identity), `actor_id` -> `users(id)` (nullable for system/agent), `environment_id` -> `environments(id)` (nullable), `event_type`, `payload`, `previous_hash`, `entry_hash`, `created_at` |

### F. Background Processing

| Entity | Purpose | Key Columns & Relationships |
|---|---|---|
| `jobs` | Persistent background task queue | `id` (PK), `job_type`, `payload`, `status`, `attempt_count`, `max_attempts`, `available_at`, `locked_at`, `locked_until`, `locked_by`, `created_at`, `completed_at` |

---

## 4. ER Diagram

```mermaid
erDiagram
    ENVIRONMENTS ||--o{ ENVIRONMENT_MEMBERSHIPS : "grants"
    USERS ||--o{ ENVIRONMENT_MEMBERSHIPS : "has"
    USERS ||--o{ SESSIONS : "owns"
    ENVIRONMENTS ||--o{ ENROLMENT_TOKENS : "scopes"
    USERS ||--o{ ENROLMENT_TOKENS : "issues"

    ENVIRONMENTS ||--o{ AGENTS : "contains"
    ENVIRONMENTS ||--o{ RESOURCES : "contains"
    AGENTS ||--o{ RESOURCES : "discovers"
    RESOURCES ||--o{ RESOURCE_OBSERVATIONS : "records"
    AGENTS ||--o{ RESOURCE_OBSERVATIONS : "reports"
    RESOURCES ||--o{ RESOURCE_EDGES : "source"
    RESOURCES ||--o{ RESOURCE_EDGES : "target"
    ENVIRONMENTS ||--o{ RESOURCE_EDGES : "scopes"

    ENVIRONMENTS ||--o{ EVENTS : "contains"
    RESOURCES ||--o{ EVENTS : "generates"
    ENVIRONMENTS ||--o{ INCIDENTS : "contains"
    INCIDENTS ||--o{ INCIDENT_EVENTS : "includes"
    EVENTS ||--o{ INCIDENT_EVENTS : "linked"
    INCIDENTS ||--o{ INCIDENT_EVIDENCE : "supported_by"
    INCIDENTS ||--o{ INCIDENT_HYPOTHESES : "investigates"

    ENVIRONMENTS ||--o{ POLICIES : "governs"
    ACTION_REGISTRY ||--o{ RECOVERY_ACTIONS : "defines"
    RESOURCES ||--o{ RECOVERY_ACTIONS : "targets"
    INCIDENTS ||--o{ RECOVERY_ACTIONS : "triggers"
    RECOVERY_ACTIONS ||--o{ APPROVALS : "requires"
    USERS ||--o{ APPROVALS : "approves"
    RECOVERY_ACTIONS ||--o{ EXECUTION_TOKENS : "authorizes"
    RECOVERY_ACTIONS ||--o{ VERIFICATION_RESULTS : "verifies"

    USERS ||--o{ AUDIT_ENTRIES : "performs"
    ENVIRONMENTS ||--o{ AUDIT_ENTRIES : "scopes"
    AUDIT_CHAIN_HEAD ||--o{ AUDIT_ENTRIES : "serializes"
```

*(Note: `jobs` is an independent operational queue table whose payloads reference domain IDs without tight foreign-key coupling so failed or retried jobs do not block lifecycle cleanup.)*

---

## 5. Primary and Foreign Key Conventions

- **UUIDv7 primary keys:** All standard primary keys use `UUID PRIMARY KEY DEFAULT uuidv7()`. PostgreSQL 18 native `uuidv7()` embeds a millisecond timestamp prefix, giving much better B-tree index locality for time-ordered inserts than random UUIDv4 values. It does **not** guarantee strict transaction commit ordering across concurrent transactions.
- **Partitioned event keys:** PostgreSQL requires the partition key to be part of every `PRIMARY KEY` and `UNIQUE` constraint on a declaratively partitioned table. Therefore:
  - `events` uses `PRIMARY KEY (id, occurred_at)`.
  - `incident_events` stores both `event_id` and `event_occurred_at` and enforces `FOREIGN KEY (event_id, event_occurred_at) REFERENCES events (id, occurred_at)`.
- **Referential integrity & soft deactivation:** Historical references (`audit_entries.actor_id`, `approvals.approver_id`, `enrolment_tokens.created_by`, `resources`) must remain valid over time. Users, environments, and decommissioned resources use `status` transitions rather than hard deletes.
- **Timestamp convention:** All timestamps use `TIMESTAMPTZ` stored in UTC (`DEFAULT now()`).

---

## 6. PostgreSQL-Specific Constraints and Indexes

### Uniqueness & Identity

- `users`: case-insensitive unique index `CREATE UNIQUE INDEX users_email_lower_uidx ON users (LOWER(email));`
- `environment_memberships`: `UNIQUE (user_id, environment_id)` with `CHECK (role IN ('viewer', 'operator', 'approver', 'admin'))`
- `sessions`: `UNIQUE (token_hash)` — raw session tokens are never stored
- `enrolment_tokens`: `UNIQUE (token_hash)` — raw enrolment tokens are never stored
- `resources`: `UNIQUE (environment_id, kind, external_key)`
- `resource_edges`: `CHECK (source_id <> target_id)` and uniqueness on `(environment_id, source_id, target_id, edge_type)`
- `action_registry`: `UNIQUE (action_type, version)`
- `policies`: `UNIQUE (environment_id, version)`
- `recovery_actions`: `UNIQUE (idempotency_key)`
- `execution_tokens`: `UNIQUE (jti)`

### Audit Hash-Chain Concurrency

A `BIGINT GENERATED ALWAYS AS IDENTITY` sequence (`seq`) assigns numeric IDs, but sequence allocation in PostgreSQL is non-blocking and can commit out of order across concurrent transactions. To prevent forks or broken `previous_hash` links in `audit_entries`:

1. Every audit insert runs inside a transaction.
2. The transaction first acquires a row lock on the singleton `audit_chain_head` row (`SELECT last_seq, last_hash FROM audit_chain_head WHERE id = 1 FOR UPDATE`).
3. The application computes `entry_hash` from `previous_hash` (`last_hash`), `actor_id`, `event_type`, `payload`, and `created_at`.
4. The transaction inserts into `audit_entries` and updates `audit_chain_head` before committing.

### Background Job Queue (`SKIP LOCKED`)

Workers claim pending jobs inside a transaction using:

```sql
SELECT id
FROM jobs
WHERE status = 'pending'
  AND available_at <= now()
ORDER BY available_at, id
FOR UPDATE SKIP LOCKED
LIMIT 1;
```

Because `SKIP LOCKED` alone does not guarantee exactly-once processing if a worker crashes mid-flight, `jobs` also tracks `attempt_count`, `max_attempts`, `locked_at`, `locked_until` (lease expiration for reclaiming stalled jobs), and idempotent worker handlers.

---

## 7. Partitioning and Retention Strategy

- **Daily range partitioning on `events`:**
  - `events` is created with `PARTITION BY RANGE (occurred_at)` and daily child partitions (`events_YYYY_MM_DD`).
  - Partition management (pre-creating upcoming daily partitions and dropping expired ones) runs via scheduled background jobs.
- **Configurable retention targets (PRD defaults):**
  - **Raw `events`:** 7 days (enforced cleanly by dropping expired daily partitions).
  - **`incidents` (with `incident_evidence`, `incident_hypotheses`):** 90 days.
  - **`audit_entries`:** 1 year (archived or pruned only by privileged maintenance outside `aegis_app`).

---

## 8. Database Roles and Permissions

A single database user that owns tables cannot be prevented from modifying them via `REVOKE`, because PostgreSQL table owners implicitly retain full privileges. AEGIS therefore separates migration ownership from runtime execution:

| Role | Purpose | Privileges |
|---|---|---|
| `aegis` | Schema owner and Goose migration runner | Owns database, schemas, tables, sequences, and partitions; runs `migrate-up` |
| `aegis_app` | Control-plane runtime connection role | `LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION`; `USAGE` on schema `public`; no `CREATE`/`TEMP` on database `aegis` and no `CREATE` on schema `public`; least-privilege table grants (`SELECT, INSERT, UPDATE` on `users`, `environments`, `enrolment_tokens`; `SELECT, INSERT, UPDATE, DELETE` on `environment_memberships`, `sessions`); **`SELECT, INSERT` only** on `audit_entries` (no `UPDATE`, `DELETE`, or `TRUNCATE`); **zero direct privileges** on `audit_chain_heads` (`SECURITY DEFINER` trigger maintains chain head); **`SELECT` only** on `audit_chain_head_status` view |

`aegis_app` cannot tamper with existing `audit_entries` rows even if application code has a bug or SQL injection flaw.

---

## 9. Migration Conventions

Per [ADR-004](adr/004-database-migrations-with-goose.md):

1. **Tooling:** Goose v3.30.2 CLI using SQL files in `migrations/`.
2. **Naming:** Zero-padded sequential prefixes, e.g. `00001_foundation_identity.sql`.
3. **Forward-only:** Migrations contain `-- +goose Up` only (no rollback `Down` SQL and no `migrate-down` target in `Makefile`). Schema corrections after commit are delivered as new numbered migrations.
4. **Immutability:** Never edit an already-applied migration file.
5. **Review & safety:** Migrations must be reviewed and committed to Git before execution.

---

## 10. Six-Stage Implementation Plan

Migrations are rolled out incrementally alongside application phases rather than in one monolithic initial script:

| Stage | Scope | Tables & Objects Introduced |
|---|---|---|
| **Stage 1: Foundation** | Phase 1 identity, access & Scout enrollment | `users`, `environments`, `environment_memberships`, `sessions`, `enrolment_tokens` |
| **Stage 2: Discovery** | Phase 1 Scout inventory | `agents`, `resources`, `resource_observations` |
| **Stage 3: Topology** | Atlas dependency graph | `resource_edges` |
| **Stage 4: Incident Management** | Event ingestion & correlation | `events` (daily partitioned), `incidents`, `incident_events`, `incident_evidence`, `incident_hypotheses` |
| **Stage 5: Governance & Recovery** | Policy, approval & verified recovery | `action_registry`, `policies`, `recovery_actions`, `approvals`, `execution_tokens`, `verification_results` |
| **Stage 6: Reliability & Hardening** | Tamper-evident audit, job queue & role separation | `audit_chain_head`, `audit_entries`, `jobs`, `aegis_app` role and `GRANT`/`REVOKE` permissions |

---

## 11. Applied P0 Migrations

The audit foundation (`00002`) was promoted into P0 alongside Stage 1 (`00001`) so every P0 control-plane mutation is recorded in an immutable hash chain from day one.

**Initialization prerequisite:** On a fresh PostgreSQL instance, the `aegis` owner role, `aegis` database, and `aegis_app` runtime role must be created **before** applying `00002_audit_foundation.sql` (see [Development Guide](development.md)).

- `migrations/00001_foundation.sql` — `users`, `environments`, `environment_memberships`, `sessions`, `enrolment_tokens`.
- `migrations/00002_audit_foundation.sql` — `pgcrypto`, `audit_chain_heads` (singleton), `audit_entries`, `SECURITY DEFINER` hash-chain trigger `maintain_audit_hash_chain()`, immutability trigger `reject_audit_mutation()`, and `aegis_app` audit grants/revocations.
- `migrations/00003_runtime_audit_read_and_grants.sql` — idempotent Stage 1 table grants for `aegis_app`, explicit `REVOKE CREATE ON SCHEMA public`, and the read-only `audit_chain_head_status` view for runtime verification.

