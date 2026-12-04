# AEGIS Audit Integrity and Verification

## Overview

AEGIS maintains an append-only, hash-chained audit log in `audit_entries`
(`migrations/00002_audit_foundation.sql`). Every row is chained chronologically
through `previous_hash` and `entry_hash` (32-byte SHA-256 digests).

## Database Trigger & Serialization

On `INSERT INTO audit_entries`, the `SECURITY DEFINER` trigger function
`maintain_audit_hash_chain()` (owned by `aegis`):

1. Locks the singleton row in `audit_chain_heads` (`FOR UPDATE`) to serialize concurrent inserts and prevent forks.
2. Sets `NEW.previous_hash` to `last_hash` (or 32 zero bytes for the genesis record).
3. Builds the canonical PostgreSQL JSONB array from stored columns:
   ```sql
   jsonb_build_array(
       NEW.id,
       NEW.occurred_at,
       NEW.environment_id,
       NEW.actor_user_id,
       NEW.event_type,
       NEW.target_type,
       NEW.target_id,
       NEW.outcome,
       NEW.correlation_id,
       NEW.details,
       encode(NEW.previous_hash, 'hex')
   )::TEXT
   ```
4. Computes `NEW.entry_hash` as `digest(convert_to(..., 'UTF8'), 'sha256')`.
5. Advances `audit_chain_heads` atomically inside the same transaction.

A second trigger (`reject_audit_mutation`) and `REVOKE UPDATE, DELETE, TRUNCATE`
prevent modifications to committed audit entries.

## Independent Go Verifier (`internal/audit`)

`audit.VerifyChain(ctx, db)` runs inside a `READ ONLY REPEATABLE READ`
transaction so `audit_entries` and `audit_chain_head_status` are inspected at
one consistent snapshot without modifying any data.

### Trust Boundary

PostgreSQL canonicalizes `TIMESTAMPTZ` formatting and `JSONB` key ordering /
spacing when constructing `jsonb_build_array(...)::TEXT`. Rather than
re-implementing PostgreSQL's `jsonb::text` serializer in Go's `encoding/json`
(which formats timestamps and JSON spacing differently), `VerifyChain` selects
the canonical JSONB text computed directly from the persisted row columns and
independently computes `sha256.Sum256` in Go to verify `entry_hash`.

### Anomalies Detected

`VerifyChain` / `VerifySnapshot` detects:

1. Modified payloads (`hash_mismatch`)
2. Invalid or malformed `entry_hash` values (`invalid_entry_hash_length`, `hash_mismatch`)
3. Broken `previous_hash` links (`missing_predecessor`, `invalid_previous_hash_length`)
4. Multiple genesis records (`multiple_genesis`) or missing genesis (`missing_genesis`)
5. Disconnected entries or unreachable cycles (`disconnected_entry`, `cycle_detected`)
6. Duplicate chain branches (`duplicate_branch`, `duplicate_entry_hash`)
7. Missing chain head (`missing_chain_head`) or multiple heads (`multiple_chain_heads`)
8. Chain head pointing to the wrong entry or hash (`chain_head_mismatch`)
9. Malformed empty chains (`chain_head_non_empty_for_empty_chain`)

## Running Verification

- Via CLI / Makefile (read-only as `aegis_app`):
  ```bash
  make audit-verify
  ```
- Via HTTP API:
  ```bash
  curl -s http://127.0.0.1:8080/api/v1/audit/verify
  ```

