package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib"
)

var (
	// ErrNotFound indicates a requested record does not exist.
	ErrNotFound = errors.New("record not found")
	// ErrConflict indicates a uniqueness constraint violation.
	ErrConflict = errors.New("record already exists")
	// ErrInvalidInput indicates invalid caller parameters.
	ErrInvalidInput = errors.New("invalid input")
)

// PoolConfig defines PostgreSQL connection pool parameters.
type PoolConfig struct {
	DatabaseURL     string
	MaxOpenConns    int
	MaxIdleConns    int
	ConnMaxLifetime time.Duration
	ConnMaxIdleTime time.Duration
}

// Environment represents a persisted AEGIS infrastructure environment.
type Environment struct {
	ID        uuid.UUID `json:"id"`
	Name      string    `json:"name"`
	Slug      string    `json:"slug"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// CreateEnvironmentInput contains validated inputs for creating an environment.
type CreateEnvironmentInput struct {
	Name          string
	Slug          string
	CorrelationID *uuid.UUID
}

// AuditEntry represents a persisted row from audit_entries.
type AuditEntry struct {
	ID            uuid.UUID       `json:"id"`
	OccurredAt    time.Time       `json:"occurred_at"`
	EnvironmentID *uuid.UUID      `json:"environment_id"`
	ActorUserID   *uuid.UUID      `json:"actor_user_id"`
	EventType     string          `json:"event_type"`
	TargetType    *string         `json:"target_type"`
	TargetID      *string         `json:"target_id"`
	Outcome       string          `json:"outcome"`
	CorrelationID *uuid.UUID      `json:"correlation_id"`
	Details       json.RawMessage `json:"details"`
	PreviousHash  string          `json:"previous_hash"`
	EntryHash     string          `json:"entry_hash"`
}

// AuditFilter controls pagination and filtering for audit queries.
type AuditFilter struct {
	EnvironmentID      *uuid.UUID
	AccessibleByUserID *uuid.UUID
	EventType          string
	Outcome            string
	Limit              int
	Offset             int
}

// Store exposes application persistence operations without leaking database internals.
type Store interface {
	Ping(ctx context.Context) error
	ListEnvironments(ctx context.Context, limit, offset int) ([]Environment, int, error)
	CreateEnvironment(ctx context.Context, input CreateEnvironmentInput) (Environment, error)
	GetEnvironment(ctx context.Context, id uuid.UUID) (Environment, error)
	ListAuditEntries(ctx context.Context, filter AuditFilter) ([]AuditEntry, int, error)
}

// DB wraps a PostgreSQL connection pool and implements Store.
type DB struct {
	pool *sql.DB
}

// Open initializes a PostgreSQL connection pool and verifies connectivity via PingContext.
func Open(ctx context.Context, cfg PoolConfig) (*DB, error) {
	if strings.TrimSpace(cfg.DatabaseURL) == "" {
		return nil, fmt.Errorf("%w: database URL is required", ErrInvalidInput)
	}

	pool, err := sql.Open("pgx", cfg.DatabaseURL)
	if err != nil {
		return nil, fmt.Errorf("open postgres pool: %w", err)
	}

	if cfg.MaxOpenConns > 0 {
		pool.SetMaxOpenConns(cfg.MaxOpenConns)
	}
	if cfg.MaxIdleConns > 0 {
		pool.SetMaxIdleConns(cfg.MaxIdleConns)
	}
	if cfg.ConnMaxLifetime > 0 {
		pool.SetConnMaxLifetime(cfg.ConnMaxLifetime)
	}
	if cfg.ConnMaxIdleTime > 0 {
		pool.SetConnMaxIdleTime(cfg.ConnMaxIdleTime)
	}

	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := pool.PingContext(pingCtx); err != nil {
		_ = pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}

	return &DB{pool: pool}, nil
}

// Ping verifies database connectivity within the supplied context.
func (d *DB) Ping(ctx context.Context) error {
	if d == nil || d.pool == nil {
		return errors.New("database pool is not initialized")
	}
	return d.pool.PingContext(ctx)
}

// Close releases all pooled database connections.
func (d *DB) Close() error {
	if d == nil || d.pool == nil {
		return nil
	}
	return d.pool.Close()
}

// Raw returns the underlying *sql.DB for specialized read-only components such as audit.VerifyChain.
func (d *DB) Raw() *sql.DB {
	if d == nil {
		return nil
	}
	return d.pool
}

// WithTx executes fn inside a database transaction, rolling back on error or panic.
func (d *DB) WithTx(ctx context.Context, fn func(ctx context.Context, tx *sql.Tx) error) error {
	if d == nil || d.pool == nil {
		return errors.New("database pool is not initialized")
	}
	tx, err := d.pool.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	defer func() {
		if r := recover(); r != nil {
			_ = tx.Rollback()
			panic(r)
		}
	}()

	if err := fn(ctx, tx); err != nil {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			return errors.Join(err, fmt.Errorf("rollback transaction: %w", rbErr))
		}
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit transaction: %w", err)
	}
	return nil
}

// ListEnvironments returns a paginated list of environments and total count.
func (d *DB) ListEnvironments(ctx context.Context, limit, offset int) ([]Environment, int, error) {
	if limit <= 0 || limit > 100 || offset < 0 {
		return nil, 0, fmt.Errorf("%w: invalid pagination bounds", ErrInvalidInput)
	}

	var total int
	if err := d.pool.QueryRowContext(ctx, `SELECT COUNT(*) FROM environments`).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count environments: %w", err)
	}

	const query = `
		SELECT id, name, slug, status, created_at, updated_at
		FROM environments
		ORDER BY created_at DESC, id DESC
		LIMIT $1 OFFSET $2
	`
	rows, err := d.pool.QueryContext(ctx, query, limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("query environments: %w", err)
	}
	defer rows.Close()

	items := make([]Environment, 0)
	for rows.Next() {
		var env Environment
		if err := rows.Scan(&env.ID, &env.Name, &env.Slug, &env.Status, &env.CreatedAt, &env.UpdatedAt); err != nil {
			return nil, 0, fmt.Errorf("scan environment: %w", err)
		}
		items = append(items, env)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate environments: %w", err)
	}
	return items, total, nil
}

// CreateEnvironment creates an environment and appends an audit entry atomically.
// If audit insertion fails, the entire transaction rolls back (fail closed).
func (d *DB) CreateEnvironment(ctx context.Context, input CreateEnvironmentInput) (Environment, error) {
	name := strings.TrimSpace(input.Name)
	slug := strings.TrimSpace(input.Slug)
	if name == "" || slug == "" {
		return Environment{}, fmt.Errorf("%w: name and slug are required", ErrInvalidInput)
	}

	var env Environment
	err := d.WithTx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		const insertEnv = `
			INSERT INTO environments (name, slug)
			VALUES ($1, $2)
			RETURNING id, name, slug, status, created_at, updated_at
		`
		if err := tx.QueryRowContext(ctx, insertEnv, name, slug).Scan(
			&env.ID,
			&env.Name,
			&env.Slug,
			&env.Status,
			&env.CreatedAt,
			&env.UpdatedAt,
		); err != nil {
			return mapPGError("insert environment", err)
		}

		targetType := "environment"
		targetID := env.ID.String()
		if _, err := appendAuditEntryTx(ctx, tx, AuditEntryInput{
			EnvironmentID: &env.ID,
			EventType:     "environment.created",
			TargetType:    &targetType,
			TargetID:      &targetID,
			Outcome:       AuditOutcomeSuccess,
			CorrelationID: input.CorrelationID,
			Details: map[string]any{
				"name":      env.Name,
				"slug":      env.Slug,
				"auth_mode": "development_unauthenticated",
			},
		}); err != nil {
			return fmt.Errorf("append environment creation audit entry: %w", err)
		}
		return nil
	})
	if err != nil {
		return Environment{}, err
	}
	return env, nil
}

// GetEnvironment fetches one environment by UUID.
func (d *DB) GetEnvironment(ctx context.Context, id uuid.UUID) (Environment, error) {
	const query = `
		SELECT id, name, slug, status, created_at, updated_at
		FROM environments
		WHERE id = $1
	`
	var env Environment
	err := d.pool.QueryRowContext(ctx, query, id).Scan(
		&env.ID,
		&env.Name,
		&env.Slug,
		&env.Status,
		&env.CreatedAt,
		&env.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return Environment{}, ErrNotFound
	}
	if err != nil {
		return Environment{}, fmt.Errorf("get environment: %w", err)
	}
	return env, nil
}

// ListAuditEntries returns paginated audit entries matching optional filters.
func (d *DB) ListAuditEntries(ctx context.Context, filter AuditFilter) ([]AuditEntry, int, error) {
	if filter.Limit <= 0 || filter.Limit > 100 || filter.Offset < 0 {
		return nil, 0, fmt.Errorf("%w: invalid pagination bounds", ErrInvalidInput)
	}

	var conditions []string
	var args []any

	if filter.EnvironmentID != nil {
		args = append(args, *filter.EnvironmentID)
		conditions = append(conditions, fmt.Sprintf("environment_id = $%d", len(args)))
	}
	if filter.AccessibleByUserID != nil {
		args = append(args, *filter.AccessibleByUserID)
		conditions = append(conditions, fmt.Sprintf("environment_id IN (SELECT environment_id FROM environment_memberships WHERE user_id = $%d)", len(args)))
	}
	if et := strings.TrimSpace(filter.EventType); et != "" {
		args = append(args, et)
		conditions = append(conditions, fmt.Sprintf("event_type = $%d", len(args)))
	}
	if oc := strings.TrimSpace(filter.Outcome); oc != "" {
		args = append(args, oc)
		conditions = append(conditions, fmt.Sprintf("outcome = $%d", len(args)))
	}

	whereClause := ""
	if len(conditions) > 0 {
		whereClause = "WHERE " + strings.Join(conditions, " AND ")
	}

	countQuery := "SELECT COUNT(*) FROM audit_entries " + whereClause
	var total int
	if err := d.pool.QueryRowContext(ctx, countQuery, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count audit entries: %w", err)
	}

	limitPos := len(args) + 1
	offsetPos := len(args) + 2
	listArgs := append(append([]any(nil), args...), filter.Limit, filter.Offset)

	listQuery := fmt.Sprintf(`
		SELECT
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
		FROM audit_entries
		%s
		ORDER BY occurred_at DESC, id DESC
		LIMIT $%d OFFSET $%d
	`, whereClause, limitPos, offsetPos)

	rows, err := d.pool.QueryContext(ctx, listQuery, listArgs...)
	if err != nil {
		return nil, 0, fmt.Errorf("query audit entries: %w", err)
	}
	defer rows.Close()

	items := make([]AuditEntry, 0)
	for rows.Next() {
		entry, err := scanAuditEntry(rows)
		if err != nil {
			return nil, 0, fmt.Errorf("scan audit entry: %w", err)
		}
		items = append(items, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate audit entries: %w", err)
	}
	return items, total, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanAuditEntry(s rowScanner) (AuditEntry, error) {
	var entry AuditEntry
	var envID, actorID, corrID uuid.NullUUID
	var targetType, targetID sql.NullString
	var detailsBytes, prevHash, entryHash []byte

	if err := s.Scan(
		&entry.ID,
		&entry.OccurredAt,
		&envID,
		&actorID,
		&entry.EventType,
		&targetType,
		&targetID,
		&entry.Outcome,
		&corrID,
		&detailsBytes,
		&prevHash,
		&entryHash,
	); err != nil {
		return AuditEntry{}, err
	}

	if envID.Valid {
		id := envID.UUID
		entry.EnvironmentID = &id
	}
	if actorID.Valid {
		id := actorID.UUID
		entry.ActorUserID = &id
	}
	if corrID.Valid {
		id := corrID.UUID
		entry.CorrelationID = &id
	}
	if targetType.Valid {
		v := targetType.String
		entry.TargetType = &v
	}
	if targetID.Valid {
		v := targetID.String
		entry.TargetID = &v
	}
	entry.Details = json.RawMessage(detailsBytes)
	entry.PreviousHash = hex.EncodeToString(prevHash)
	entry.EntryHash = hex.EncodeToString(entryHash)
	return entry, nil
}

func mapPGError(op string, err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505":
			return fmt.Errorf("%s: %w", op, ErrConflict)
		case "23503":
			return fmt.Errorf("%s: %w", op, ErrNotFound)
		case "23514", "22P02":
			return fmt.Errorf("%s: %w", op, ErrInvalidInput)
		}
	}
	return fmt.Errorf("%s: %w", op, err)
}
