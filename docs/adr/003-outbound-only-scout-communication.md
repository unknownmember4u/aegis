# ADR-003: Outbound-Only Scout Communication

- **Status:** Accepted
- **Date:** 2026-12-03
- **Decision owners:** AEGIS project

## Context

AEGIS Scout agents run on monitored Linux hosts and discover local
infrastructure, report events and execute approved registered actions.

Opening inbound network ports on monitored hosts increases their
attack surface and complicates deployment behind NAT and firewalls.

The architecture should allow agents to communicate securely with
the control plane without requiring inbound connectivity to targets.

## Decision

Scout initiates and maintains an outbound gRPC connection to the
AEGIS control plane.

The control plane does not initiate inbound network connections
to monitored Scout hosts.

The connection supports:

- Agent registration and protocol negotiation.
- Heartbeats and health reporting.
- Resource snapshots and incremental updates.
- Runtime event delivery.
- Registered action delivery.
- Execution results and state reconciliation.

Server-to-agent instructions are delivered through the established
agent-initiated connection.

## Security Requirements

- Authenticate agents using individual certificates.
- Use mutual TLS for off-host communication.
- Validate agent identity and authorization.
- Use short-lived, one-use signed execution tokens.
- Bind execution authorization to the intended action and target.
- Reject expired, replayed or invalid execution tokens.
- Do not expose arbitrary shell execution through the agent protocol.

## Disconnection Behaviour

When the control plane is unreachable:

- Scout attempts reconnection with bounded backoff.
- Scout buffers events within a configured storage limit.
- Scout does not execute expired or unauthorized instructions.
- The control plane marks disconnected agents as stale.
- Reconnection triggers state reconciliation.

If the agent's bounded event buffer is full, it must apply an explicit
overflow policy and report lost-event information when communication
resumes.

## Alternatives Considered

### Control plane initiates connections to agents

Rejected because monitored hosts would require inbound connectivity
and potentially exposed listening ports.

### Polling over HTTP

Deferred because the initial design requires a persistent bidirectional
communication channel for event delivery and remote action results.

## Consequences

### Positive

- No inbound agent ports required.
- Better compatibility with NAT and restrictive firewalls.
- Centralized communication and authorization.
- Persistent communication supports bidirectional messages.
- Reduced network exposure on monitored hosts.

### Negative

- Persistent connections require lifecycle and reconnection handling.
- The control plane must manage concurrent agent streams.
- Disconnected agents cannot receive new instructions.
- Event buffering and reconciliation add implementation complexity.

## Revisit Conditions

Reconsider the transport only if measured connection scale,
network compatibility or operational requirements demonstrate
that the current gRPC streaming design is insufficient.

