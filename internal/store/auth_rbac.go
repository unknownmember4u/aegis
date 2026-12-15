package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/mail"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	// RoleViewer grants read-only access within an environment.
	RoleViewer = "viewer"
	// RoleOperator grants operational execution permissions without approval or admin rights.
	RoleOperator = "operator"
	// RoleApprover grants approval permissions without operational execution or admin rights.
	RoleApprover = "approver"
	// RoleAdmin grants environment administration and defined lower-level permissions.
	RoleAdmin = "admin"

	// OrgRoleMember is the default organization role with no global administration privileges.
	OrgRoleMember = "member"
	// OrgRoleAdmin grants organization-level administration capabilities without implicit environment membership.
	OrgRoleAdmin = "org_admin"

	// UserStatusActive indicates an active user account permitted to authenticate.
	UserStatusActive = "active"
	// UserStatusDisabled indicates a disabled user account barred from authentication.
	UserStatusDisabled = "disabled"

	// AuditOutcomeSuccess represents a succeeded action or check.
	AuditOutcomeSuccess = "success"
	// AuditOutcomeFailure represents a failed operation.
	AuditOutcomeFailure = "failure"
	// AuditOutcomeDenied represents an authorization or policy denial.
	AuditOutcomeDenied = "denied"
	// AuditOutcomePending represents an action awaiting completion or approval.
	AuditOutcomePending = "pending"

	// usersBootstrapLockID is a fixed advisory lock key serializing user bootstrap
	// and user provisioning transactions against PostgreSQL.
	usersBootstrapLockID int64 = 0x41454749535F5553 // "AEGIS_US"
	maxEmailLength             = 254
	maxPasswordHashLen         = 512
)

var (
	// ErrBootstrapCompleted indicates an initial administrator already exists and
	// unrestricted public bootstrap registration is closed.
	ErrBootstrapCompleted = errors.New("initial administrator bootstrap has already been completed")
	// ErrLastAdmin indicates an operation would remove or demote the last admin of an environment.
	ErrLastAdmin = errors.New("cannot remove or demote the last administrator of an environment")
	// ErrLastOrgAdmin indicates an operation would demote or disable the last active organization administrator.
	ErrLastOrgAdmin = errors.New("cannot remove or demote the last active organization administrator")

	zeroTokenHash [32]byte

	forbiddenAuditDetailKeys = map[string]struct{}{
		"password":      {},
		"password_hash": {},
		"passphrase":    {},
		"token":         {},
		"raw_token":     {},
		"session_token": {},
		"access_token":  {},
		"refresh_token": {},
		"token_hash":    {},
		"secret":        {},
		"client_secret": {},
		"api_key":       {},
		"private_key":   {},
	}
)

// User represents a local AEGIS user account.
type User struct {
	ID           uuid.UUID `json:"id"`
	Email        string    `json:"email"`
	PasswordHash string    `json:"-"`
	Status       string    `json:"status"`
	OrgRole      string    `json:"org_role"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// LogValue prevents PasswordHash from ever being emitted in structured logs.
func (u User) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("id", u.ID.String()),
		slog.String("email", u.Email),
		slog.String("status", u.Status),
		slog.String("org_role", u.OrgRole),
	)
}

// Session represents a persisted user session (never containing raw tokens or hashes).
type Session struct {
	ID         uuid.UUID  `json:"id"`
	UserID     uuid.UUID  `json:"user_id"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	LastSeenAt *time.Time `json:"last_seen_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

// AuthenticatedSession pairs an active Session with its active User.
type AuthenticatedSession struct {
	Session Session
	User    User
}

// EnvironmentMembership represents a user's role scoped to a specific environment.
type EnvironmentMembership struct {
	UserID            uuid.UUID `json:"user_id"`
	EnvironmentID     uuid.UUID `json:"environment_id"`
	Role              string    `json:"role"`
	EnvironmentStatus string    `json:"environment_status,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
}

// EnvironmentMembershipWithEnv describes a user's membership along with environment metadata.
type EnvironmentMembershipWithEnv struct {
	UserID            uuid.UUID `json:"user_id"`
	EnvironmentID     uuid.UUID `json:"environment_id"`
	EnvironmentName   string    `json:"environment_name"`
	EnvironmentSlug   string    `json:"environment_slug"`
	EnvironmentStatus string    `json:"environment_status"`
	Role              string    `json:"role"`
	CreatedAt         time.Time `json:"created_at"`
}

// EnvironmentMembershipDetail describes a membership within an environment along with user metadata.
type EnvironmentMembershipDetail struct {
	UserID        uuid.UUID `json:"user_id"`
	Email         string    `json:"email"`
	UserStatus    string    `json:"user_status"`
	EnvironmentID uuid.UUID `json:"environment_id"`
	Role          string    `json:"role"`
	CreatedAt     time.Time `json:"created_at"`
}

// BootstrapAdminInput contains validated inputs for atomic initial administrator bootstrap.
type BootstrapAdminInput struct {
	Email           string
	PasswordHash    string
	EnvironmentName string
	EnvironmentSlug string
	CorrelationID   *uuid.UUID
}

// BootstrapAdminResult returns the created initial administrator and optional initial environment.
type BootstrapAdminResult struct {
	User        User                   `json:"user"`
	Environment *Environment           `json:"environment,omitempty"`
	Membership  *EnvironmentMembership `json:"membership,omitempty"`
}

// CreateUserInput contains inputs for authorized account provisioning after bootstrap.
type CreateUserInput struct {
	Email         string
	PasswordHash  string
	Status        string
	ActorUserID   *uuid.UUID
	EnvironmentID *uuid.UUID
	CorrelationID *uuid.UUID
}

// UpdateUserStatusInput contains inputs for updating a user's account status.
type UpdateUserStatusInput struct {
	UserID        uuid.UUID
	Status        string
	ActorUserID   *uuid.UUID
	CorrelationID *uuid.UUID
}

// UpdateUserOrgRoleInput contains inputs for granting or revoking org_admin on a user.
type UpdateUserOrgRoleInput struct {
	UserID        uuid.UUID
	OrgRole       string
	ActorUserID   *uuid.UUID
	CorrelationID *uuid.UUID
}

// CreateSessionInput contains inputs for creating a hashed session record.
type CreateSessionInput struct {
	UserID        uuid.UUID
	TokenHash     [32]byte
	ExpiresAt     time.Time
	RecordAudit   bool
	CorrelationID *uuid.UUID
}

// RevokeSessionInput contains inputs for revoking a specific session by ID.
type RevokeSessionInput struct {
	SessionID     uuid.UUID
	OwnerUserID   *uuid.UUID
	ActorUserID   *uuid.UUID
	EventType     string
	CorrelationID *uuid.UUID
}

// CreateEnvironmentWithAdminInput contains inputs for creating an environment and assigning creator admin role.
type CreateEnvironmentWithAdminInput struct {
	Name          string
	Slug          string
	CreatorUserID uuid.UUID
	CorrelationID *uuid.UUID
}

// UpsertMembershipInput contains inputs for assigning or updating an environment-scoped role.
type UpsertMembershipInput struct {
	UserID        uuid.UUID
	EnvironmentID uuid.UUID
	Role          string
	ActorUserID   *uuid.UUID
	CorrelationID *uuid.UUID
}

// DeleteMembershipInput contains inputs for revoking an environment-scoped membership.
type DeleteMembershipInput struct {
	UserID        uuid.UUID
	EnvironmentID uuid.UUID
	ActorUserID   *uuid.UUID
	CorrelationID *uuid.UUID
}

// AuditEntryInput contains validated inputs for appending an audit record.
type AuditEntryInput struct {
	EnvironmentID *uuid.UUID
	ActorUserID   *uuid.UUID
	EventType     string
	TargetType    *string
	TargetID      *string
	Outcome       string
	CorrelationID *uuid.UUID
	Details       map[string]any
}

// AuthStore defines persistence operations for user bootstrap, accounts, sessions, and audit events.
type AuthStore interface {
	HasUsers(ctx context.Context) (bool, error)
	BootstrapAdmin(ctx context.Context, input BootstrapAdminInput) (BootstrapAdminResult, error)
	CreateUser(ctx context.Context, input CreateUserInput) (User, error)
	GetUserByEmail(ctx context.Context, email string) (User, error)
	GetUserByID(ctx context.Context, id uuid.UUID) (User, error)
	UpdateUserStatus(ctx context.Context, input UpdateUserStatusInput) (User, error)
	UpdateUserOrgRole(ctx context.Context, input UpdateUserOrgRoleInput) (User, error)
	CreateSession(ctx context.Context, input CreateSessionInput) (Session, error)
	GetActiveSessionByTokenHash(ctx context.Context, tokenHash [32]byte) (AuthenticatedSession, error)
	TouchSession(ctx context.Context, sessionID uuid.UUID) error
	RevokeSessionByID(ctx context.Context, input RevokeSessionInput) error
	RevokeSessionByTokenHash(ctx context.Context, tokenHash [32]byte, correlationID *uuid.UUID) (Session, error)
	RevokeAllUserSessions(ctx context.Context, userID uuid.UUID, actorUserID *uuid.UUID, correlationID *uuid.UUID) (int64, error)
	AppendAuditEntry(ctx context.Context, input AuditEntryInput) (AuditEntry, error)
}

// RBACStore defines persistence operations for environment-scoped memberships and access queries.
type RBACStore interface {
	CountEnvironments(ctx context.Context) (int, error)
	ListEnvironmentsForUser(ctx context.Context, userID uuid.UUID, limit, offset int) ([]Environment, int, error)
	CreateEnvironmentWithAdmin(ctx context.Context, input CreateEnvironmentWithAdminInput) (Environment, EnvironmentMembership, error)
	GetEnvironmentMembership(ctx context.Context, userID, environmentID uuid.UUID) (EnvironmentMembership, error)
	ListUserMemberships(ctx context.Context, userID uuid.UUID) ([]EnvironmentMembershipWithEnv, error)
	HasAnyAdminMembership(ctx context.Context, userID uuid.UUID) (bool, error)
	HasAnyMembership(ctx context.Context, userID uuid.UUID) (bool, error)
	ListEnvironmentMemberships(ctx context.Context, environmentID uuid.UUID, limit, offset int) ([]EnvironmentMembershipDetail, int, error)
	GetEnvironmentMembershipDetail(ctx context.Context, userID, environmentID uuid.UUID) (EnvironmentMembershipDetail, error)
	UpsertEnvironmentMembership(ctx context.Context, input UpsertMembershipInput) (EnvironmentMembership, error)
	DeleteEnvironmentMembership(ctx context.Context, input DeleteMembershipInput) error
}

var (
	_ Store     = (*DB)(nil)
	_ AuthStore = (*DB)(nil)
	_ RBACStore = (*DB)(nil)
)

// IsValidRole returns true when role is one of viewer, operator, approver, or admin.
func IsValidRole(role string) bool {
	switch role {
	case RoleViewer, RoleOperator, RoleApprover, RoleAdmin:
		return true
	default:
		return false
	}
}

// IsValidUserStatus returns true when status is active or disabled.
func IsValidUserStatus(status string) bool {
	return status == UserStatusActive || status == UserStatusDisabled
}

// IsValidOrgRole returns true when role is member or org_admin.
func IsValidOrgRole(role string) bool {
	return role == OrgRoleMember || role == OrgRoleAdmin
}

// IsValidAuditOutcome returns true when outcome matches the audit_entries CHECK constraint.
func IsValidAuditOutcome(outcome string) bool {
	switch outcome {
	case AuditOutcomeSuccess, AuditOutcomeFailure, AuditOutcomeDenied, AuditOutcomePending:
		return true
	default:
		return false
	}
}

// HasUsers reports whether at least one user exists in the database.
func (d *DB) HasUsers(ctx context.Context) (bool, error) {
	var exists bool
	if err := d.pool.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users)`).Scan(&exists); err != nil {
		return false, fmt.Errorf("check users existence: %w", err)
	}
	return exists, nil
}

// BootstrapAdmin atomically creates the first administrator user when no users exist.
// Concurrent bootstrap requests are serialized with a PostgreSQL transaction advisory lock;
// once any user exists, subsequent calls fail closed with ErrBootstrapCompleted.
func (d *DB) BootstrapAdmin(ctx context.Context, input BootstrapAdminInput) (BootstrapAdminResult, error) {
	email, err := normalizeEmail(input.Email)
	if err != nil {
		return BootstrapAdminResult{}, err
	}
	if err := validatePasswordHash(input.PasswordHash); err != nil {
		return BootstrapAdminResult{}, err
	}

	envName := strings.TrimSpace(input.EnvironmentName)
	envSlug := strings.TrimSpace(input.EnvironmentSlug)
	createEnv := envName != "" || envSlug != ""
	if createEnv && (envName == "" || envSlug == "") {
		return BootstrapAdminResult{}, fmt.Errorf("%w: both environment name and slug must be provided together", ErrInvalidInput)
	}

	var result BootstrapAdminResult
	err = d.WithTx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, usersBootstrapLockID); err != nil {
			return fmt.Errorf("acquire bootstrap advisory lock: %w", err)
		}

		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users)`).Scan(&exists); err != nil {
			return fmt.Errorf("check existing users during bootstrap: %w", err)
		}
		if exists {
			return ErrBootstrapCompleted
		}

		const insertUser = `
			INSERT INTO users (email, password_hash, status, org_role)
			VALUES ($1, $2, $3, $4)
			RETURNING id, email, password_hash, status, org_role, created_at, updated_at
		`
		if err := tx.QueryRowContext(ctx, insertUser, email, input.PasswordHash, UserStatusActive, OrgRoleAdmin).Scan(
			&result.User.ID,
			&result.User.Email,
			&result.User.PasswordHash,
			&result.User.Status,
			&result.User.OrgRole,
			&result.User.CreatedAt,
			&result.User.UpdatedAt,
		); err != nil {
			return mapPGError("bootstrap user", err)
		}

		var auditEnvID *uuid.UUID
		if createEnv {
			env, membership, err := insertEnvironmentWithAdminTx(ctx, tx, CreateEnvironmentWithAdminInput{
				Name:          envName,
				Slug:          envSlug,
				CreatorUserID: result.User.ID,
				CorrelationID: input.CorrelationID,
			})
			if err != nil {
				return err
			}
			result.Environment = &env
			result.Membership = &membership
			auditEnvID = &env.ID
		}

		targetType := "user"
		targetID := result.User.ID.String()
		if _, err := appendAuditEntryTx(ctx, tx, AuditEntryInput{
			EnvironmentID: auditEnvID,
			ActorUserID:   &result.User.ID,
			EventType:     "auth.bootstrap.admin_created",
			TargetType:    &targetType,
			TargetID:      &targetID,
			Outcome:       AuditOutcomeSuccess,
			CorrelationID: input.CorrelationID,
			Details: map[string]any{
				"email":            result.User.Email,
				"with_environment": createEnv,
			},
		}); err != nil {
			return fmt.Errorf("append bootstrap audit entry: %w", err)
		}
		return nil
	})
	if err != nil {
		return BootstrapAdminResult{}, err
	}
	return result, nil
}

// CreateUser provisions a new user account and records a user.provisioned audit entry atomically.
func (d *DB) CreateUser(ctx context.Context, input CreateUserInput) (User, error) {
	email, err := normalizeEmail(input.Email)
	if err != nil {
		return User{}, err
	}
	if err := validatePasswordHash(input.PasswordHash); err != nil {
		return User{}, err
	}
	status := strings.TrimSpace(input.Status)
	if status == "" {
		status = UserStatusActive
	}
	if !IsValidUserStatus(status) {
		return User{}, fmt.Errorf("%w: invalid user status %q", ErrInvalidInput, status)
	}

	var user User
	err = d.WithTx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, usersBootstrapLockID); err != nil {
			return fmt.Errorf("acquire user lock: %w", err)
		}

		const insertUser = `
			INSERT INTO users (email, password_hash, status, org_role)
			VALUES ($1, $2, $3, $4)
			RETURNING id, email, password_hash, status, org_role, created_at, updated_at
		`
		if err := tx.QueryRowContext(ctx, insertUser, email, input.PasswordHash, status, OrgRoleMember).Scan(
			&user.ID,
			&user.Email,
			&user.PasswordHash,
			&user.Status,
			&user.OrgRole,
			&user.CreatedAt,
			&user.UpdatedAt,
		); err != nil {
			return mapPGError("create user", err)
		}

		targetType := "user"
		targetID := user.ID.String()
		if _, err := appendAuditEntryTx(ctx, tx, AuditEntryInput{
			EnvironmentID: input.EnvironmentID,
			ActorUserID:   input.ActorUserID,
			EventType:     "user.provisioned",
			TargetType:    &targetType,
			TargetID:      &targetID,
			Outcome:       AuditOutcomeSuccess,
			CorrelationID: input.CorrelationID,
			Details: map[string]any{
				"email":  user.Email,
				"status": user.Status,
			},
		}); err != nil {
			return fmt.Errorf("append user provisioned audit entry: %w", err)
		}
		return nil
	})
	if err != nil {
		return User{}, err
	}
	return user, nil
}

// GetUserByEmail fetches a user account by case-insensitive email address.
func (d *DB) GetUserByEmail(ctx context.Context, email string) (User, error) {
	normalized, err := normalizeEmail(email)
	if err != nil {
		return User{}, err
	}

	const query = `
		SELECT id, email, password_hash, status, org_role, created_at, updated_at
		FROM users
		WHERE LOWER(email) = LOWER($1)
	`
	var u User
	err = d.pool.QueryRowContext(ctx, query, normalized).Scan(
		&u.ID,
		&u.Email,
		&u.PasswordHash,
		&u.Status,
		&u.OrgRole,
		&u.CreatedAt,
		&u.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("get user by email: %w", err)
	}
	return u, nil
}

// GetUserByID fetches a user account by UUID (without loading password_hash).
func (d *DB) GetUserByID(ctx context.Context, id uuid.UUID) (User, error) {
	if id == uuid.Nil {
		return User{}, fmt.Errorf("%w: user ID is required", ErrInvalidInput)
	}
	const query = `
		SELECT id, email, status, org_role, created_at, updated_at
		FROM users
		WHERE id = $1
	`
	var u User
	err := d.pool.QueryRowContext(ctx, query, id).Scan(
		&u.ID,
		&u.Email,
		&u.Status,
		&u.OrgRole,
		&u.CreatedAt,
		&u.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("get user by id: %w", err)
	}
	return u, nil
}

// UpdateUserStatus updates a user's status and revokes active sessions when disabled.
// It fails with ErrLastOrgAdmin if disabling the sole active organization administrator.
func (d *DB) UpdateUserStatus(ctx context.Context, input UpdateUserStatusInput) (User, error) {
	if input.UserID == uuid.Nil {
		return User{}, fmt.Errorf("%w: user ID is required", ErrInvalidInput)
	}
	if !IsValidUserStatus(input.Status) {
		return User{}, fmt.Errorf("%w: invalid user status %q", ErrInvalidInput, input.Status)
	}

	var user User
	err := d.WithTx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, usersBootstrapLockID); err != nil {
			return fmt.Errorf("acquire user lock: %w", err)
		}

		var prevStatus, prevOrgRole string
		err := tx.QueryRowContext(ctx, `SELECT status, org_role FROM users WHERE id = $1 FOR UPDATE`, input.UserID).Scan(&prevStatus, &prevOrgRole)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("lock user for status update: %w", err)
		}

		if input.Status == UserStatusDisabled && prevStatus == UserStatusActive && prevOrgRole == OrgRoleAdmin {
			activeAdmins, err := countActiveOrgAdminsTx(ctx, tx)
			if err != nil {
				return err
			}
			if activeAdmins <= 1 {
				return ErrLastOrgAdmin
			}
		}

		const updateQ = `
			UPDATE users
			SET status = $2, updated_at = NOW()
			WHERE id = $1
			RETURNING id, email, status, org_role, created_at, updated_at
		`
		err = tx.QueryRowContext(ctx, updateQ, input.UserID, input.Status).Scan(
			&user.ID,
			&user.Email,
			&user.Status,
			&user.OrgRole,
			&user.CreatedAt,
			&user.UpdatedAt,
		)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return mapPGError("update user status", err)
		}

		var revokedSessions int64
		if input.Status == UserStatusDisabled {
			res, err := tx.ExecContext(ctx, `
				UPDATE sessions
				SET revoked_at = NOW()
				WHERE user_id = $1 AND revoked_at IS NULL
			`, user.ID)
			if err != nil {
				return fmt.Errorf("revoke sessions for disabled user: %w", err)
			}
			revokedSessions, _ = res.RowsAffected()
		}

		targetType := "user"
		targetID := user.ID.String()
		if _, err := appendAuditEntryTx(ctx, tx, AuditEntryInput{
			ActorUserID:   input.ActorUserID,
			EventType:     "user.status_updated",
			TargetType:    &targetType,
			TargetID:      &targetID,
			Outcome:       AuditOutcomeSuccess,
			CorrelationID: input.CorrelationID,
			Details: map[string]any{
				"status":           user.Status,
				"revoked_sessions": revokedSessions,
			},
		}); err != nil {
			return fmt.Errorf("append user status audit entry: %w", err)
		}
		return nil
	})
	if err != nil {
		return User{}, err
	}
	return user, nil
}

// UpdateUserOrgRole grants or revokes org_admin for a user inside an atomic transaction.
// It fails with ErrLastOrgAdmin if demoting the last active organization administrator.
func (d *DB) UpdateUserOrgRole(ctx context.Context, input UpdateUserOrgRoleInput) (User, error) {
	if input.UserID == uuid.Nil {
		return User{}, fmt.Errorf("%w: user ID is required", ErrInvalidInput)
	}
	if !IsValidOrgRole(input.OrgRole) {
		return User{}, fmt.Errorf("%w: invalid org_role %q", ErrInvalidInput, input.OrgRole)
	}

	var user User
	err := d.WithTx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, usersBootstrapLockID); err != nil {
			return fmt.Errorf("acquire user lock: %w", err)
		}

		var prevStatus, prevOrgRole string
		err := tx.QueryRowContext(ctx, `SELECT status, org_role FROM users WHERE id = $1 FOR UPDATE`, input.UserID).Scan(&prevStatus, &prevOrgRole)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("lock user for org role update: %w", err)
		}

		if input.OrgRole == OrgRoleAdmin && prevStatus != UserStatusActive {
			return fmt.Errorf("%w: cannot grant org_admin to a disabled user", ErrInvalidInput)
		}
		if prevOrgRole == OrgRoleAdmin && input.OrgRole != OrgRoleAdmin && prevStatus == UserStatusActive {
			activeAdmins, err := countActiveOrgAdminsTx(ctx, tx)
			if err != nil {
				return err
			}
			if activeAdmins <= 1 {
				return ErrLastOrgAdmin
			}
		}

		const updateQ = `
			UPDATE users
			SET org_role = $2, updated_at = NOW()
			WHERE id = $1
			RETURNING id, email, status, org_role, created_at, updated_at
		`
		if err := tx.QueryRowContext(ctx, updateQ, input.UserID, input.OrgRole).Scan(
			&user.ID,
			&user.Email,
			&user.Status,
			&user.OrgRole,
			&user.CreatedAt,
			&user.UpdatedAt,
		); err != nil {
			return mapPGError("update user org_role", err)
		}

		targetType := "user"
		targetID := user.ID.String()
		if _, err := appendAuditEntryTx(ctx, tx, AuditEntryInput{
			ActorUserID:   input.ActorUserID,
			EventType:     "user.org_role_changed",
			TargetType:    &targetType,
			TargetID:      &targetID,
			Outcome:       AuditOutcomeSuccess,
			CorrelationID: input.CorrelationID,
			Details: map[string]any{
				"previous_org_role": prevOrgRole,
				"org_role":          user.OrgRole,
			},
		}); err != nil {
			return fmt.Errorf("append org role change audit entry: %w", err)
		}
		return nil
	})
	if err != nil {
		return User{}, err
	}
	return user, nil
}

func countActiveOrgAdminsTx(ctx context.Context, tx *sql.Tx) (int, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id FROM users WHERE org_role = 'org_admin' AND status = 'active' FOR UPDATE`)
	if err != nil {
		return 0, fmt.Errorf("lock active org admins: %w", err)
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return 0, fmt.Errorf("scan active org admin: %w", err)
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("iterate active org admins: %w", err)
	}
	return count, nil
}

// CreateSession stores a SHA-256 hashed session token and optionally appends a login audit entry atomically.
func (d *DB) CreateSession(ctx context.Context, input CreateSessionInput) (Session, error) {
	if input.UserID == uuid.Nil {
		return Session{}, fmt.Errorf("%w: user ID is required", ErrInvalidInput)
	}
	if subtle.ConstantTimeCompare(input.TokenHash[:], zeroTokenHash[:]) == 1 {
		return Session{}, fmt.Errorf("%w: non-zero SHA-256 token hash is required", ErrInvalidInput)
	}
	now := time.Now().UTC()
	expiresAt := input.ExpiresAt.UTC()
	if !expiresAt.After(now) {
		return Session{}, fmt.Errorf("%w: session expires_at must be in the future", ErrInvalidInput)
	}

	var sess Session
	err := d.WithTx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		const insertQ = `
			INSERT INTO sessions (user_id, token_hash, created_at, expires_at)
			VALUES ($1, $2, $3, $4)
			RETURNING id, user_id, created_at, expires_at, last_seen_at, revoked_at
		`
		var lastSeen, revoked sql.NullTime
		if err := tx.QueryRowContext(ctx, insertQ, input.UserID, input.TokenHash[:], now, expiresAt).Scan(
			&sess.ID,
			&sess.UserID,
			&sess.CreatedAt,
			&sess.ExpiresAt,
			&lastSeen,
			&revoked,
		); err != nil {
			return mapPGError("create session", err)
		}
		if lastSeen.Valid {
			t := lastSeen.Time
			sess.LastSeenAt = &t
		}
		if revoked.Valid {
			t := revoked.Time
			sess.RevokedAt = &t
		}

		if input.RecordAudit {
			targetType := "session"
			targetID := sess.ID.String()
			if _, err := appendAuditEntryTx(ctx, tx, AuditEntryInput{
				ActorUserID:   &sess.UserID,
				EventType:     "auth.login.succeeded",
				TargetType:    &targetType,
				TargetID:      &targetID,
				Outcome:       AuditOutcomeSuccess,
				CorrelationID: input.CorrelationID,
				Details: map[string]any{
					"expires_at": sess.ExpiresAt.UTC().Format(time.RFC3339),
				},
			}); err != nil {
				return fmt.Errorf("append login audit entry: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return Session{}, err
	}
	return sess, nil
}

// GetActiveSessionByTokenHash resolves an unrevoked, unexpired session belonging to an active user.
// Password hashes are intentionally excluded from the query.
func (d *DB) GetActiveSessionByTokenHash(ctx context.Context, tokenHash [32]byte) (AuthenticatedSession, error) {
	if subtle.ConstantTimeCompare(tokenHash[:], zeroTokenHash[:]) == 1 {
		return AuthenticatedSession{}, ErrNotFound
	}

	const query = `
		SELECT
			s.id, s.user_id, s.created_at, s.expires_at, s.last_seen_at, s.revoked_at,
			u.id, u.email, u.status, u.org_role, u.created_at, u.updated_at
		FROM sessions s
		JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = $1
		  AND s.revoked_at IS NULL
		  AND s.expires_at > NOW()
		  AND u.status = 'active'
	`
	var out AuthenticatedSession
	var lastSeen, revoked sql.NullTime
	err := d.pool.QueryRowContext(ctx, query, tokenHash[:]).Scan(
		&out.Session.ID,
		&out.Session.UserID,
		&out.Session.CreatedAt,
		&out.Session.ExpiresAt,
		&lastSeen,
		&revoked,
		&out.User.ID,
		&out.User.Email,
		&out.User.Status,
		&out.User.OrgRole,
		&out.User.CreatedAt,
		&out.User.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return AuthenticatedSession{}, ErrNotFound
	}
	if err != nil {
		return AuthenticatedSession{}, fmt.Errorf("get active session: %w", err)
	}
	if lastSeen.Valid {
		t := lastSeen.Time
		out.Session.LastSeenAt = &t
	}
	if revoked.Valid {
		t := revoked.Time
		out.Session.RevokedAt = &t
	}
	return out, nil
}

// TouchSession updates last_seen_at for an active session.
func (d *DB) TouchSession(ctx context.Context, sessionID uuid.UUID) error {
	if sessionID == uuid.Nil {
		return fmt.Errorf("%w: session ID is required", ErrInvalidInput)
	}
	const query = `
		UPDATE sessions
		SET last_seen_at = NOW()
		WHERE id = $1 AND revoked_at IS NULL AND expires_at > NOW()
	`
	if _, err := d.pool.ExecContext(ctx, query, sessionID); err != nil {
		return fmt.Errorf("touch session: %w", err)
	}
	return nil
}

// RevokeSessionByID revokes an active session by ID and optionally records an audit event atomically.
func (d *DB) RevokeSessionByID(ctx context.Context, input RevokeSessionInput) error {
	if input.SessionID == uuid.Nil {
		return fmt.Errorf("%w: session ID is required", ErrInvalidInput)
	}

	return d.WithTx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var targetUserID uuid.UUID
		var err error
		if input.OwnerUserID != nil {
			err = tx.QueryRowContext(ctx, `
				UPDATE sessions
				SET revoked_at = NOW()
				WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL
				RETURNING user_id
			`, input.SessionID, *input.OwnerUserID).Scan(&targetUserID)
		} else {
			err = tx.QueryRowContext(ctx, `
				UPDATE sessions
				SET revoked_at = NOW()
				WHERE id = $1 AND revoked_at IS NULL
				RETURNING user_id
			`, input.SessionID).Scan(&targetUserID)
		}
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("revoke session by id: %w", err)
		}

		eventType := strings.TrimSpace(input.EventType)
		if eventType != "" {
			actorID := input.ActorUserID
			if actorID == nil {
				actorID = &targetUserID
			}
			targetType := "session"
			targetID := input.SessionID.String()
			if _, err := appendAuditEntryTx(ctx, tx, AuditEntryInput{
				ActorUserID:   actorID,
				EventType:     eventType,
				TargetType:    &targetType,
				TargetID:      &targetID,
				Outcome:       AuditOutcomeSuccess,
				CorrelationID: input.CorrelationID,
				Details: map[string]any{
					"session_id": input.SessionID.String(),
				},
			}); err != nil {
				return fmt.Errorf("append session revocation audit entry: %w", err)
			}
		}
		return nil
	})
}

// RevokeSessionByTokenHash revokes an active session matching tokenHash and records auth.logout atomically.
func (d *DB) RevokeSessionByTokenHash(ctx context.Context, tokenHash [32]byte, correlationID *uuid.UUID) (Session, error) {
	if subtle.ConstantTimeCompare(tokenHash[:], zeroTokenHash[:]) == 1 {
		return Session{}, ErrNotFound
	}

	var sess Session
	err := d.WithTx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		const updateQ = `
			UPDATE sessions
			SET revoked_at = NOW()
			WHERE token_hash = $1 AND revoked_at IS NULL
			RETURNING id, user_id, created_at, expires_at, last_seen_at, revoked_at
		`
		var lastSeen, revoked sql.NullTime
		err := tx.QueryRowContext(ctx, updateQ, tokenHash[:]).Scan(
			&sess.ID,
			&sess.UserID,
			&sess.CreatedAt,
			&sess.ExpiresAt,
			&lastSeen,
			&revoked,
		)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("revoke session by token hash: %w", err)
		}
		if lastSeen.Valid {
			t := lastSeen.Time
			sess.LastSeenAt = &t
		}
		if revoked.Valid {
			t := revoked.Time
			sess.RevokedAt = &t
		}

		targetType := "session"
		targetID := sess.ID.String()
		if _, err := appendAuditEntryTx(ctx, tx, AuditEntryInput{
			ActorUserID:   &sess.UserID,
			EventType:     "auth.logout",
			TargetType:    &targetType,
			TargetID:      &targetID,
			Outcome:       AuditOutcomeSuccess,
			CorrelationID: correlationID,
			Details: map[string]any{
				"session_id": sess.ID.String(),
			},
		}); err != nil {
			return fmt.Errorf("append logout audit entry: %w", err)
		}
		return nil
	})
	if err != nil {
		return Session{}, err
	}
	return sess, nil
}

// RevokeAllUserSessions revokes all active sessions for userID and appends an audit entry when any are revoked.
func (d *DB) RevokeAllUserSessions(ctx context.Context, userID uuid.UUID, actorUserID *uuid.UUID, correlationID *uuid.UUID) (int64, error) {
	if userID == uuid.Nil {
		return 0, fmt.Errorf("%w: user ID is required", ErrInvalidInput)
	}

	var count int64
	err := d.WithTx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
			UPDATE sessions
			SET revoked_at = NOW()
			WHERE user_id = $1 AND revoked_at IS NULL
		`, userID)
		if err != nil {
			return fmt.Errorf("revoke all user sessions: %w", err)
		}
		count, _ = res.RowsAffected()
		if count == 0 {
			return nil
		}

		actor := actorUserID
		if actor == nil {
			actor = &userID
		}
		targetType := "user"
		targetID := userID.String()
		if _, err := appendAuditEntryTx(ctx, tx, AuditEntryInput{
			ActorUserID:   actor,
			EventType:     "session.revoked_all",
			TargetType:    &targetType,
			TargetID:      &targetID,
			Outcome:       AuditOutcomeSuccess,
			CorrelationID: correlationID,
			Details: map[string]any{
				"revoked_count": count,
			},
		}); err != nil {
			return fmt.Errorf("append revoke all sessions audit entry: %w", err)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return count, nil
}

// AppendAuditEntry appends a single record to the hash-chained audit_entries table.
func (d *DB) AppendAuditEntry(ctx context.Context, input AuditEntryInput) (AuditEntry, error) {
	if _, _, err := prepareAuditEntryInput(input); err != nil {
		return AuditEntry{}, err
	}
	var entry AuditEntry
	err := d.WithTx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var err error
		entry, err = appendAuditEntryTx(ctx, tx, input)
		return err
	})
	if err != nil {
		return AuditEntry{}, err
	}
	return entry, nil
}

// CountEnvironments returns the total number of persisted environments.
func (d *DB) CountEnvironments(ctx context.Context) (int, error) {
	var total int
	if err := d.pool.QueryRowContext(ctx, `SELECT COUNT(*) FROM environments`).Scan(&total); err != nil {
		return 0, fmt.Errorf("count environments: %w", err)
	}
	return total, nil
}

// ListEnvironmentsForUser returns paginated environments in which userID holds a membership.
func (d *DB) ListEnvironmentsForUser(ctx context.Context, userID uuid.UUID, limit, offset int) ([]Environment, int, error) {
	if userID == uuid.Nil {
		return nil, 0, fmt.Errorf("%w: user ID is required", ErrInvalidInput)
	}
	if limit <= 0 || limit > 100 || offset < 0 {
		return nil, 0, fmt.Errorf("%w: invalid pagination bounds", ErrInvalidInput)
	}

	var total int
	const countQ = `
		SELECT COUNT(*)
		FROM environments e
		JOIN environment_memberships m ON m.environment_id = e.id
		WHERE m.user_id = $1
	`
	if err := d.pool.QueryRowContext(ctx, countQ, userID).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count user environments: %w", err)
	}

	const listQ = `
		SELECT e.id, e.name, e.slug, e.status, e.created_at, e.updated_at
		FROM environments e
		JOIN environment_memberships m ON m.environment_id = e.id
		WHERE m.user_id = $1
		ORDER BY e.created_at DESC, e.id DESC
		LIMIT $2 OFFSET $3
	`
	rows, err := d.pool.QueryContext(ctx, listQ, userID, limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("query user environments: %w", err)
	}
	defer rows.Close()

	items := make([]Environment, 0)
	for rows.Next() {
		var env Environment
		if err := rows.Scan(&env.ID, &env.Name, &env.Slug, &env.Status, &env.CreatedAt, &env.UpdatedAt); err != nil {
			return nil, 0, fmt.Errorf("scan user environment: %w", err)
		}
		items = append(items, env)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate user environments: %w", err)
	}
	return items, total, nil
}

// CreateEnvironmentWithAdmin creates an environment, grants the creator admin membership,
// and appends an environment.created audit entry inside one atomic transaction.
func (d *DB) CreateEnvironmentWithAdmin(ctx context.Context, input CreateEnvironmentWithAdminInput) (Environment, EnvironmentMembership, error) {
	var env Environment
	var membership EnvironmentMembership
	err := d.WithTx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var err error
		env, membership, err = insertEnvironmentWithAdminTx(ctx, tx, input)
		return err
	})
	if err != nil {
		return Environment{}, EnvironmentMembership{}, err
	}
	return env, membership, nil
}

func insertEnvironmentWithAdminTx(ctx context.Context, tx *sql.Tx, input CreateEnvironmentWithAdminInput) (Environment, EnvironmentMembership, error) {
	name := strings.TrimSpace(input.Name)
	slug := strings.TrimSpace(input.Slug)
	if name == "" || slug == "" || input.CreatorUserID == uuid.Nil {
		return Environment{}, EnvironmentMembership{}, fmt.Errorf("%w: name, slug, and creator_user_id are required", ErrInvalidInput)
	}

	const insertEnv = `
		INSERT INTO environments (name, slug)
		VALUES ($1, $2)
		RETURNING id, name, slug, status, created_at, updated_at
	`
	var env Environment
	if err := tx.QueryRowContext(ctx, insertEnv, name, slug).Scan(
		&env.ID,
		&env.Name,
		&env.Slug,
		&env.Status,
		&env.CreatedAt,
		&env.UpdatedAt,
	); err != nil {
		return Environment{}, EnvironmentMembership{}, mapPGError("insert environment", err)
	}

	const insertMembership = `
		INSERT INTO environment_memberships (user_id, environment_id, role)
		VALUES ($1, $2, $3)
		RETURNING user_id, environment_id, role, created_at
	`
	var membership EnvironmentMembership
	if err := tx.QueryRowContext(ctx, insertMembership, input.CreatorUserID, env.ID, RoleAdmin).Scan(
		&membership.UserID,
		&membership.EnvironmentID,
		&membership.Role,
		&membership.CreatedAt,
	); err != nil {
		return Environment{}, EnvironmentMembership{}, mapPGError("insert creator admin membership", err)
	}
	membership.EnvironmentStatus = env.Status

	targetType := "environment"
	targetID := env.ID.String()
	if _, err := appendAuditEntryTx(ctx, tx, AuditEntryInput{
		EnvironmentID: &env.ID,
		ActorUserID:   &input.CreatorUserID,
		EventType:     "environment.created",
		TargetType:    &targetType,
		TargetID:      &targetID,
		Outcome:       AuditOutcomeSuccess,
		CorrelationID: input.CorrelationID,
		Details: map[string]any{
			"name": env.Name,
			"slug": env.Slug,
		},
	}); err != nil {
		return Environment{}, EnvironmentMembership{}, fmt.Errorf("append environment creation audit entry: %w", err)
	}
	return env, membership, nil
}

// GetEnvironmentMembership fetches a user's membership and environment status for environmentID.
func (d *DB) GetEnvironmentMembership(ctx context.Context, userID, environmentID uuid.UUID) (EnvironmentMembership, error) {
	if userID == uuid.Nil || environmentID == uuid.Nil {
		return EnvironmentMembership{}, fmt.Errorf("%w: user_id and environment_id are required", ErrInvalidInput)
	}

	const query = `
		SELECT m.user_id, m.environment_id, m.role, e.status, m.created_at
		FROM environment_memberships m
		JOIN environments e ON e.id = m.environment_id
		WHERE m.user_id = $1 AND m.environment_id = $2
	`
	var m EnvironmentMembership
	err := d.pool.QueryRowContext(ctx, query, userID, environmentID).Scan(
		&m.UserID,
		&m.EnvironmentID,
		&m.Role,
		&m.EnvironmentStatus,
		&m.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return EnvironmentMembership{}, ErrNotFound
	}
	if err != nil {
		return EnvironmentMembership{}, fmt.Errorf("get environment membership: %w", err)
	}
	return m, nil
}

// ListUserMemberships returns all environment memberships held by userID.
func (d *DB) ListUserMemberships(ctx context.Context, userID uuid.UUID) ([]EnvironmentMembershipWithEnv, error) {
	if userID == uuid.Nil {
		return nil, fmt.Errorf("%w: user ID is required", ErrInvalidInput)
	}

	const query = `
		SELECT m.user_id, m.environment_id, e.name, e.slug, e.status, m.role, m.created_at
		FROM environment_memberships m
		JOIN environments e ON e.id = m.environment_id
		WHERE m.user_id = $1
		ORDER BY e.created_at DESC, e.id DESC
	`
	rows, err := d.pool.QueryContext(ctx, query, userID)
	if err != nil {
		return nil, fmt.Errorf("list user memberships: %w", err)
	}
	defer rows.Close()

	items := make([]EnvironmentMembershipWithEnv, 0)
	for rows.Next() {
		var m EnvironmentMembershipWithEnv
		if err := rows.Scan(
			&m.UserID,
			&m.EnvironmentID,
			&m.EnvironmentName,
			&m.EnvironmentSlug,
			&m.EnvironmentStatus,
			&m.Role,
			&m.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan user membership: %w", err)
		}
		items = append(items, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate user memberships: %w", err)
	}
	return items, nil
}

// HasAnyAdminMembership reports whether userID holds the admin role in any active environment.
func (d *DB) HasAnyAdminMembership(ctx context.Context, userID uuid.UUID) (bool, error) {
	if userID == uuid.Nil {
		return false, fmt.Errorf("%w: user ID is required", ErrInvalidInput)
	}
	var has bool
	const query = `
		SELECT EXISTS (
			SELECT 1
			FROM environment_memberships m
			JOIN environments e ON e.id = m.environment_id
			WHERE m.user_id = $1 AND m.role = 'admin' AND e.status = 'active'
		)
	`
	if err := d.pool.QueryRowContext(ctx, query, userID).Scan(&has); err != nil {
		return false, fmt.Errorf("check any admin membership: %w", err)
	}
	return has, nil
}

// HasAnyMembership reports whether userID holds any membership in an active environment.
func (d *DB) HasAnyMembership(ctx context.Context, userID uuid.UUID) (bool, error) {
	if userID == uuid.Nil {
		return false, fmt.Errorf("%w: user ID is required", ErrInvalidInput)
	}
	var has bool
	const query = `
		SELECT EXISTS (
			SELECT 1
			FROM environment_memberships m
			JOIN environments e ON e.id = m.environment_id
			WHERE m.user_id = $1 AND e.status = 'active'
		)
	`
	if err := d.pool.QueryRowContext(ctx, query, userID).Scan(&has); err != nil {
		return false, fmt.Errorf("check any membership: %w", err)
	}
	return has, nil
}

// ListEnvironmentMemberships returns paginated memberships for an environment.
func (d *DB) ListEnvironmentMemberships(ctx context.Context, environmentID uuid.UUID, limit, offset int) ([]EnvironmentMembershipDetail, int, error) {
	if environmentID == uuid.Nil {
		return nil, 0, fmt.Errorf("%w: environment ID is required", ErrInvalidInput)
	}
	if limit <= 0 || limit > 100 || offset < 0 {
		return nil, 0, fmt.Errorf("%w: invalid pagination bounds", ErrInvalidInput)
	}

	var total int
	if err := d.pool.QueryRowContext(ctx, `SELECT COUNT(*) FROM environment_memberships WHERE environment_id = $1`, environmentID).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count environment memberships: %w", err)
	}

	const query = `
		SELECT m.user_id, u.email, u.status, m.environment_id, m.role, m.created_at
		FROM environment_memberships m
		JOIN users u ON u.id = m.user_id
		WHERE m.environment_id = $1
		ORDER BY m.created_at ASC, m.user_id ASC
		LIMIT $2 OFFSET $3
	`
	rows, err := d.pool.QueryContext(ctx, query, environmentID, limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("query environment memberships: %w", err)
	}
	defer rows.Close()

	items := make([]EnvironmentMembershipDetail, 0)
	for rows.Next() {
		var m EnvironmentMembershipDetail
		if err := rows.Scan(&m.UserID, &m.Email, &m.UserStatus, &m.EnvironmentID, &m.Role, &m.CreatedAt); err != nil {
			return nil, 0, fmt.Errorf("scan environment membership: %w", err)
		}
		items = append(items, m)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate environment memberships: %w", err)
	}
	return items, total, nil
}

// GetEnvironmentMembershipDetail fetches one membership with user metadata for environmentID.
func (d *DB) GetEnvironmentMembershipDetail(ctx context.Context, userID, environmentID uuid.UUID) (EnvironmentMembershipDetail, error) {
	if userID == uuid.Nil || environmentID == uuid.Nil {
		return EnvironmentMembershipDetail{}, fmt.Errorf("%w: user_id and environment_id are required", ErrInvalidInput)
	}

	const query = `
		SELECT m.user_id, u.email, u.status, m.environment_id, m.role, m.created_at
		FROM environment_memberships m
		JOIN users u ON u.id = m.user_id
		WHERE m.user_id = $1 AND m.environment_id = $2
	`
	var m EnvironmentMembershipDetail
	err := d.pool.QueryRowContext(ctx, query, userID, environmentID).Scan(
		&m.UserID,
		&m.Email,
		&m.UserStatus,
		&m.EnvironmentID,
		&m.Role,
		&m.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return EnvironmentMembershipDetail{}, ErrNotFound
	}
	if err != nil {
		return EnvironmentMembershipDetail{}, fmt.Errorf("get environment membership detail: %w", err)
	}
	return m, nil
}

// UpsertEnvironmentMembership assigns or updates a user's role in an environment.
// It locks the environment row to serialize concurrent membership updates and fails with
// ErrLastAdmin if an update would demote the sole administrator of the environment.
func (d *DB) UpsertEnvironmentMembership(ctx context.Context, input UpsertMembershipInput) (EnvironmentMembership, error) {
	if input.UserID == uuid.Nil || input.EnvironmentID == uuid.Nil {
		return EnvironmentMembership{}, fmt.Errorf("%w: user_id and environment_id are required", ErrInvalidInput)
	}
	if !IsValidRole(input.Role) {
		return EnvironmentMembership{}, fmt.Errorf("%w: invalid role %q", ErrInvalidInput, input.Role)
	}

	var membership EnvironmentMembership
	err := d.WithTx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		envStatus, rolesByUser, err := lockEnvironmentMembershipsTx(ctx, tx, input.EnvironmentID)
		if err != nil {
			return err
		}

		prevRole, existed := rolesByUser[input.UserID]
		if existed && prevRole == RoleAdmin && input.Role != RoleAdmin && countRole(rolesByUser, RoleAdmin) <= 1 {
			return ErrLastAdmin
		}

		const upsertQ = `
			INSERT INTO environment_memberships (user_id, environment_id, role)
			VALUES ($1, $2, $3)
			ON CONFLICT (user_id, environment_id)
			DO UPDATE SET role = EXCLUDED.role
			RETURNING user_id, environment_id, role, created_at
		`
		if err := tx.QueryRowContext(ctx, upsertQ, input.UserID, input.EnvironmentID, input.Role).Scan(
			&membership.UserID,
			&membership.EnvironmentID,
			&membership.Role,
			&membership.CreatedAt,
		); err != nil {
			return mapPGError("upsert environment membership", err)
		}
		membership.EnvironmentStatus = envStatus

		eventType := "membership.created"
		details := map[string]any{
			"role": input.Role,
		}
		if existed {
			eventType = "membership.role_changed"
			details["previous_role"] = prevRole
		}

		targetType := "user"
		targetID := input.UserID.String()
		if _, err := appendAuditEntryTx(ctx, tx, AuditEntryInput{
			EnvironmentID: &input.EnvironmentID,
			ActorUserID:   input.ActorUserID,
			EventType:     eventType,
			TargetType:    &targetType,
			TargetID:      &targetID,
			Outcome:       AuditOutcomeSuccess,
			CorrelationID: input.CorrelationID,
			Details:       details,
		}); err != nil {
			return fmt.Errorf("append membership audit entry: %w", err)
		}
		return nil
	})
	if err != nil {
		return EnvironmentMembership{}, err
	}
	return membership, nil
}

// DeleteEnvironmentMembership revokes a user's membership in an environment.
// It fails with ErrLastAdmin if removing the membership would leave zero administrators.
func (d *DB) DeleteEnvironmentMembership(ctx context.Context, input DeleteMembershipInput) error {
	if input.UserID == uuid.Nil || input.EnvironmentID == uuid.Nil {
		return fmt.Errorf("%w: user_id and environment_id are required", ErrInvalidInput)
	}

	return d.WithTx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		_, rolesByUser, err := lockEnvironmentMembershipsTx(ctx, tx, input.EnvironmentID)
		if err != nil {
			return err
		}

		prevRole, existed := rolesByUser[input.UserID]
		if !existed {
			return ErrNotFound
		}
		if prevRole == RoleAdmin && countRole(rolesByUser, RoleAdmin) <= 1 {
			return ErrLastAdmin
		}

		res, err := tx.ExecContext(ctx, `
			DELETE FROM environment_memberships
			WHERE user_id = $1 AND environment_id = $2
		`, input.UserID, input.EnvironmentID)
		if err != nil {
			return fmt.Errorf("delete environment membership: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}

		targetType := "user"
		targetID := input.UserID.String()
		if _, err := appendAuditEntryTx(ctx, tx, AuditEntryInput{
			EnvironmentID: &input.EnvironmentID,
			ActorUserID:   input.ActorUserID,
			EventType:     "membership.deleted",
			TargetType:    &targetType,
			TargetID:      &targetID,
			Outcome:       AuditOutcomeSuccess,
			CorrelationID: input.CorrelationID,
			Details: map[string]any{
				"previous_role": prevRole,
			},
		}); err != nil {
			return fmt.Errorf("append membership revocation audit entry: %w", err)
		}
		return nil
	})
}

func lockEnvironmentMembershipsTx(ctx context.Context, tx *sql.Tx, envID uuid.UUID) (string, map[uuid.UUID]string, error) {
	var envStatus string
	err := tx.QueryRowContext(ctx, `SELECT status FROM environments WHERE id = $1 FOR UPDATE`, envID).Scan(&envStatus)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, ErrNotFound
	}
	if err != nil {
		return "", nil, fmt.Errorf("lock environment for membership update: %w", err)
	}

	rows, err := tx.QueryContext(ctx, `SELECT user_id, role FROM environment_memberships WHERE environment_id = $1 FOR UPDATE`, envID)
	if err != nil {
		return "", nil, fmt.Errorf("query environment memberships for update: %w", err)
	}
	defer rows.Close()

	rolesByUser := make(map[uuid.UUID]string)
	for rows.Next() {
		var uid uuid.UUID
		var role string
		if err := rows.Scan(&uid, &role); err != nil {
			return "", nil, fmt.Errorf("scan environment membership: %w", err)
		}
		rolesByUser[uid] = role
	}
	if err := rows.Err(); err != nil {
		return "", nil, fmt.Errorf("iterate environment memberships: %w", err)
	}
	return envStatus, rolesByUser, nil
}

func countRole(roles map[uuid.UUID]string, target string) int {
	n := 0
	for _, r := range roles {
		if r == target {
			n++
		}
	}
	return n
}

func prepareAuditEntryInput(input AuditEntryInput) (string, string, error) {
	eventType := strings.TrimSpace(input.EventType)
	if eventType == "" {
		return "", "", fmt.Errorf("%w: event_type is required", ErrInvalidInput)
	}
	if !IsValidAuditOutcome(input.Outcome) {
		return "", "", fmt.Errorf("%w: invalid audit outcome %q", ErrInvalidInput, input.Outcome)
	}
	if input.TargetType != nil && strings.TrimSpace(*input.TargetType) == "" {
		return "", "", fmt.Errorf("%w: target_type must not be blank when set", ErrInvalidInput)
	}

	detailsJSON, err := marshalSafeAuditDetails(input.Details)
	if err != nil {
		return "", "", err
	}
	return eventType, detailsJSON, nil
}

func appendAuditEntryTx(ctx context.Context, tx *sql.Tx, input AuditEntryInput) (AuditEntry, error) {
	eventType, detailsJSON, err := prepareAuditEntryInput(input)
	if err != nil {
		return AuditEntry{}, err
	}

	const insertAudit = `
		INSERT INTO audit_entries (
			environment_id,
			actor_user_id,
			event_type,
			target_type,
			target_id,
			outcome,
			correlation_id,
			details
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb)
		RETURNING
			id,
			occurred_at,
			environment_id,
			actor_user_id,
			event_type,
			target_type,
			target_id,
			outcome,
			correlation_id,
			details,
			previous_hash,
			entry_hash
	`
	row := tx.QueryRowContext(
		ctx,
		insertAudit,
		nullableUUIDArg(input.EnvironmentID),
		nullableUUIDArg(input.ActorUserID),
		eventType,
		nullableStringArg(input.TargetType),
		nullableStringArg(input.TargetID),
		input.Outcome,
		nullableUUIDArg(input.CorrelationID),
		detailsJSON,
	)
	entry, err := scanAuditEntry(row)
	if err != nil {
		return AuditEntry{}, mapPGError("append audit entry", err)
	}
	return entry, nil
}

func marshalSafeAuditDetails(details map[string]any) (string, error) {
	if len(details) == 0 {
		return "{}", nil
	}
	if err := checkNoSecretAuditKeys(details); err != nil {
		return "", err
	}
	raw, err := json.Marshal(details)
	if err != nil {
		return "", fmt.Errorf("marshal audit details: %w", err)
	}
	return string(raw), nil
}

func checkNoSecretAuditKeys(v any) error {
	switch typed := v.(type) {
	case map[string]any:
		for k, val := range typed {
			if _, forbidden := forbiddenAuditDetailKeys[strings.ToLower(strings.TrimSpace(k))]; forbidden {
				return fmt.Errorf("%w: forbidden secret key %q in audit details", ErrInvalidInput, k)
			}
			if err := checkNoSecretAuditKeys(val); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range typed {
			if err := checkNoSecretAuditKeys(item); err != nil {
				return err
			}
		}
	}
	return nil
}

func normalizeEmail(raw string) (string, error) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" || len(trimmed) > maxEmailLength {
		return "", fmt.Errorf("%w: email must be between 1 and %d characters", ErrInvalidInput, maxEmailLength)
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return "", fmt.Errorf("%w: email must not contain whitespace", ErrInvalidInput)
	}
	addr, err := mail.ParseAddress(trimmed)
	if err != nil || strings.ToLower(addr.Address) != trimmed || !strings.Contains(trimmed, "@") {
		return "", fmt.Errorf("%w: invalid email format", ErrInvalidInput)
	}
	return trimmed, nil
}

func validatePasswordHash(hash string) error {
	trimmed := strings.TrimSpace(hash)
	if trimmed == "" || len(trimmed) > maxPasswordHashLen {
		return fmt.Errorf("%w: password_hash must be non-empty and at most %d bytes", ErrInvalidInput, maxPasswordHashLen)
	}
	return nil
}

func nullableUUIDArg(id *uuid.UUID) any {
	if id == nil {
		return nil
	}
	return *id
}

func nullableStringArg(s *string) any {
	if s == nil {
		return nil
	}
	return *s
}
