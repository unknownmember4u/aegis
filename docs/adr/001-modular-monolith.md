# ADR-001: Modular Monolith Architecture

- **Status:** Accepted
- **Date:** 2026-12-03
- **Decision owners:** AEGIS project

## Context

AEGIS requires several cooperating capabilities, including API handling,
infrastructure inventory, incident detection, simulation, policy evaluation,
recovery, verification, audit logging and persistent storage.

The initial implementation is being developed by a small team, initially
a single developer, with limited local computing resources.

A distributed microservices architecture would introduce additional
deployment, networking, observability and operational complexity.

## Decision

Build the Go control plane as a modular monolith.

All core control-plane modules will run within one application process
while maintaining explicit internal boundaries and responsibilities.

Initial modules:

- API gateway
- Atlas (inventory and topology)
- Incident engine
- Simulator
- Guardian (policy and approvals)
- Recovery
- Verifier
- Audit
- Store (persistence)

Scout remains a separate agent executable. Brain remains a separate,
optional Python service. Console remains a separate web application.

## Alternatives Considered

### Microservices

Rejected for the initial implementation because they introduce additional
deployment and operational complexity, consume more resources and make
cross-service transactions harder to manage.

### Fully distributed architecture

Rejected because independent deployment and scaling are not initial
requirements.

## Consequences

### Positive

- Simpler local development and deployment.
- Lower resource overhead.
- Easier debugging and integration testing.
- Modules can share database transactions where appropriate.
- Clear internal boundaries preserve future extraction options.

### Negative

- Core modules scale together.
- A control-plane process failure can affect multiple modules.
- Internal module boundaries must be enforced through code organization
  and dependency rules.

## Revisit Conditions

Reconsider this decision if specific modules require independent scaling,
deployment, fault isolation or separate operational ownership.

