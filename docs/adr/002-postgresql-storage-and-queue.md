# ADR-002: PostgreSQL for Primary Storage and Job Queue

- **Status:** Accepted
- **Date:** 2026-12-03
- **Decision owners:** AEGIS project

## Context

AEGIS needs persistent storage for:

- Environments and registered agents.
- Infrastructure resources and dependencies.
- Incidents and evidence.
- Recovery actions and execution states.
- Policy decisions and approvals.
- Audit records.
- Background jobs.

The initial architecture should minimize operational dependencies and
support reliable local development.

Introducing a separate database and message broker would increase
deployment and maintenance complexity.

## Decision

Use PostgreSQL as the primary persistent database.

PostgreSQL will store application state, infrastructure inventory,
dependency graph data and background job records.

Use PostgreSQL row locking with
SELECT ... FOR UPDATE SKIP LOCKED
to coordinate concurrent background workers.

The initial implementation will not require a separate message broker.

## Alternatives Considered

### PostgreSQL with a separate message broker

Deferred because the initial workload does not justify the additional
infrastructure dependency.

### Redis

Deferred because a separate Redis service would increase operational
complexity and introduce another stateful dependency.

### RabbitMQ

Deferred because the initial application does not require a dedicated
message-broker deployment.

## Consequences

### Positive

- One primary stateful infrastructure dependency.
- Persistent job records.
- Transactional updates to application state and job records.
- Simpler local deployment.
- Concurrent workers can claim jobs using row locking.

### Negative

- Database and job workloads share resources.
- Queue throughput depends on PostgreSQL capacity.
- Queue cleanup, retry handling and worker coordination require
  careful implementation.
- PostgreSQL is not a replacement for every messaging workload.

## Implementation Constraints

- Use transactions when claiming jobs.
- Use SKIP LOCKED to avoid workers claiming the same available job.
- Define retry limits and job expiration.
- Make job processing idempotent where required.
- Preserve accepted recovery actions across control-plane restarts.

## Revisit Conditions

Reconsider a dedicated broker if measured throughput, queue latency,
isolation requirements or event distribution needs exceed what
PostgreSQL can reasonably support.

