# AEGIS Security Model (Phase 1 Auth & RBAC)

## Implemented Security Controls

1. **Database Role Separation**
   - `aegis` owns the database schema and runs Goose migrations only.
   - `aegis_app` is the runtime control-plane role. `internal/config` refuses to start `controlplane` if `AEGIS_DATABASE_URL` uses the `aegis` owner role.
   - `aegis_app` has `SELECT, INSERT` only on `audit_entries` (plus `BEFORE UPDATE OR DELETE` immutability trigger protection), zero privileges on `audit_chain_heads`, `SELECT` only on `audit_chain_head_status`, and no `CREATE` privilege on schema `public`.
2. **Authentication, Password Hashing & Session Security**
   - Initial administrator setup uses atomic, race-safe `POST /api/v1/auth/bootstrap` serialized by a PostgreSQL transaction advisory lock; unrestricted public registration is permanently disabled once any user exists.
   - Passwords are hashed using Argon2id (`golang.org/x/crypto/argon2`, `m=65536` KiB, `t=3`, `p=4`, 16-byte `crypto/rand` salt) bounded by a configurable concurrency semaphore (`AEGIS_AUTH_ARGON2_MAX_CONCURRENT`).
   - Login responses are uniform across wrong passwords, unknown emails, and disabled accounts, using dummy Argon2id verification to mitigate timing-based user enumeration.
   - Sessions use 32-byte `crypto/rand` tokens stored exclusively as SHA-256 `token_hash` digests in PostgreSQL, delivered in `HttpOnly`, `SameSite=Lax`, `Path=/` (`Secure` in staging/production) cookies, and never returned in JSON responses.
   - Authentication endpoints are protected by a bounded-memory single-instance IP and normalized-email rate limiter (`AuthRateLimiter`).
3. **CSRF & Origin Protection**
   - All state-changing `/api/v1/*` routes (`POST`, `PUT`, `PATCH`, `DELETE`) enforce Fetch Metadata (`Sec-Fetch-Site` / `Sec-Fetch-Mode`), strict `Origin`/`Referer` validation against `AEGIS_TRUSTED_ORIGINS` (loopback-only defaults in dev/test, explicit HTTPS required in staging/production), and constant-time double-submit validation (`aegis_csrf` cookie + `X-CSRF-Token` header).
4. **Strict Separation of Environment RBAC & Organization Roles**
   - **Environment-scoped roles** (`viewer`, `operator`, `approver`, `admin` in `environment_memberships`) grant permissions strictly within the target `environment_id`. `operator` (`action:propose`, `action:execute`) and `approver` (`action:approve`) are separated, and concurrent demotion or removal of the last environment `admin` is blocked (`409 Conflict`).
   - **Organization roles** (`member`, `org_admin` in `users.org_role`) govern organization-wide operations (`organization:environment:create`, `organization:user:provision`, `organization:audit:verify`, `organization:user:manage_roles`). Environment `admin` memberships never grant organization-level privileges, and `org_admin` never automatically grants access to individual environments.
   - Concurrent demotion or deactivation of the last active `org_admin` is rejected (`409 Conflict`).
5. **Fail-Closed Audit Recording**
   - Mutations (`environment.created`, `user.provisioned`, `user.org_role_changed`, `membership.created`, `membership.role_changed`, `membership.deleted`) append audit entries inside the same database transaction and roll back on failure.
   - Mandatory authorization denials (`authorization.denied`) fail closed (`500`) if audit persistence fails.
6. **Secret Handling & Input Safety**
   - `.env` is ignored by `.gitignore` and restricted to `0600`.
   - `ControlPlaneConfig`, `store.User`, `auth.SessionToken`, and `auth.IssuedSession` implement redaction (`slog.LogValuer` / `json:"-"`) so DB credentials, password hashes, and session tokens are never logged or serialized.
   - HTTP handlers enforce `DisallowUnknownFields`, `http.MaxBytesReader`, request timeouts, and parameterized SQL queries.

## Break-Glass `org_admin` Recovery Procedure

Because AEGIS rejects removing or disabling the last active `org_admin` via the API, normal lockouts can only occur if all active `org_admin` credentials are lost or locked out. Recovery requires privileged host and database owner (`aegis`) access:

1. **Authenticate to the database host** as an infrastructure administrator with access to the PostgreSQL `aegis` owner credentials (never `aegis_app`).
2. **Inspect active administrators and audit history** inside a transaction:
   ```sql
   SELECT id, email, status, org_role FROM users WHERE org_role = 'org_admin';
   ```
3. **Promote or re-enable a verified recovery user** inside a single transaction and append an explicit audit entry (preserving the hash chain via `maintain_audit_hash_chain()`):
   - Re-activate or promote an existing verified user (`UPDATE users SET status = 'active', org_role = 'org_admin', updated_at = NOW() WHERE id = '<user_uuid>';`).
   - Revoke any compromised sessions for lost accounts (`UPDATE sessions SET revoked_at = NOW() WHERE user_id = '<compromised_uuid>' AND revoked_at IS NULL;`).
   - Insert a `breakglass.org_admin_recovered` record into `audit_entries` with `outcome = 'success'` and non-secret justification metadata in `details`.
4. **Rotate credentials immediately**: have the recovered `org_admin` log in, verify `GET /api/v1/audit/verify`, and inspect recent `audit_entries` for unauthorized activity.

## Deferred Functionality & Remaining Limitations

- **Token-based invitation onboarding (deferred):** Post-bootstrap onboarding currently uses controlled `org_admin` account provisioning (`POST /api/v1/users`). Self-service email invitation tokens (allowing invited users to set their own initial password without an administrator knowing it) are deferred to a future phase.
- **Single-instance rate limiting:** `AuthRateLimiter` stores bounded counters in memory; limits reset on restart and are not shared across horizontal replicas.
- **Transport & Scout enrolment:** Live gRPC/mTLS Scout transport and enrolment-token redemption belong to the next phase.
