//go:build integration

package integration_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/unknownmember4u/aegis/internal/api"
	"github.com/unknownmember4u/aegis/internal/audit"
	"github.com/unknownmember4u/aegis/internal/auth"
	"github.com/unknownmember4u/aegis/internal/store"
)

const isolatedTestDBName = "aegis_test"

func testAdminAndAppURLs(t *testing.T) (adminMaintURL, adminTestURL, appTestURL string) {
	t.Helper()

	adminMaintURL = strings.TrimSpace(os.Getenv("AEGIS_TEST_ADMIN_URL"))
	if adminMaintURL == "" {
		dbPass := strings.TrimSpace(os.Getenv("AEGIS_DB_PASSWORD"))
		if dbPass == "" {
			t.Skip("AEGIS_TEST_ADMIN_URL or AEGIS_DB_PASSWORD must be set for integration tests")
		}
		adminMaintURL = (&url.URL{
			Scheme:   "postgres",
			User:     url.UserPassword("aegis", dbPass),
			Host:     "127.0.0.1:5432",
			Path:     "/aegis",
			RawQuery: "sslmode=disable",
		}).String()
	}

	adminTestURL = replaceDBName(t, adminMaintURL, isolatedTestDBName)

	appTestURL = strings.TrimSpace(os.Getenv("AEGIS_TEST_APP_URL"))
	if appTestURL == "" {
		appPass := strings.TrimSpace(os.Getenv("AEGIS_APP_DB_PASSWORD"))
		if appPass == "" {
			t.Skip("AEGIS_TEST_APP_URL or AEGIS_APP_DB_PASSWORD must be set for integration tests")
		}
		u, err := url.Parse(adminTestURL)
		if err != nil {
			t.Fatalf("parse admin test url: %v", err)
		}
		u.User = url.UserPassword("aegis_app", appPass)
		appTestURL = u.String()
	} else {
		appTestURL = replaceDBName(t, appTestURL, isolatedTestDBName)
	}

	return adminMaintURL, adminTestURL, appTestURL
}

func replaceDBName(t *testing.T, rawURL, dbName string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse postgres URL: %v", err)
	}
	u.Path = "/" + dbName
	return u.String()
}

func setupIsolatedTestDB(t *testing.T) (*sql.DB, *store.DB) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	adminMaintURL, adminTestURL, appTestURL := testAdminAndAppURLs(t)

	maintDB, err := sql.Open("pgx", adminMaintURL)
	if err != nil {
		t.Fatalf("open maintenance DB: %v", err)
	}
	t.Cleanup(func() {
		_, _ = maintDB.ExecContext(context.Background(), fmt.Sprintf("DROP DATABASE IF EXISTS %s WITH (FORCE)", isolatedTestDBName))
		_ = maintDB.Close()
	})

	if _, err := maintDB.ExecContext(ctx, fmt.Sprintf("DROP DATABASE IF EXISTS %s WITH (FORCE)", isolatedTestDBName)); err != nil {
		t.Fatalf("drop existing isolated test DB: %v", err)
	}
	if _, err := maintDB.ExecContext(ctx, fmt.Sprintf("CREATE DATABASE %s OWNER aegis", isolatedTestDBName)); err != nil {
		t.Fatalf("create isolated test DB: %v", err)
	}

	adminDB, err := sql.Open("pgx", adminTestURL)
	if err != nil {
		t.Fatalf("open isolated admin DB: %v", err)
	}
	t.Cleanup(func() {
		_ = adminDB.Close()
	})

	applyAllMigrations(t, ctx, adminDB)

	appStore, err := store.Open(ctx, store.PoolConfig{
		DatabaseURL:  appTestURL,
		MaxOpenConns: 5,
		MaxIdleConns: 2,
	})
	if err != nil {
		t.Fatalf("open runtime store against isolated test DB: %v", err)
	}
	t.Cleanup(func() {
		_ = appStore.Close()
	})

	return adminDB, appStore
}

func applyAllMigrations(t *testing.T, ctx context.Context, db *sql.DB) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "..", "migrations", "*.sql"))
	if err != nil || len(files) == 0 {
		t.Fatalf("find migrations: err=%v count=%d", err, len(files))
	}

	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read migration %s: %v", f, err)
		}
		sqlText := stripGooseDirectives(string(raw))
		if _, err := db.ExecContext(ctx, sqlText); err != nil {
			t.Fatalf("apply migration %s: %v", f, err)
		}
	}
}

func stripGooseDirectives(raw string) string {
	var out strings.Builder
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "-- +goose") {
			continue
		}
		out.WriteString(line)
		out.WriteByte('\n')
	}
	return out.String()
}

func TestRuntimeConnectionAndEnvironmentAuditFlow(t *testing.T) {
	_, appStore := setupIsolatedTestDB(t)
	ctx := context.Background()

	hasher, err := auth.NewPasswordHasher(auth.DefaultArgon2Params(), auth.DefaultArgon2MaxConcurrent)
	if err != nil {
		t.Fatalf("NewPasswordHasher: %v", err)
	}
	sessMgr, err := auth.NewSessionManagerWithHasher(appStore, time.Hour, hasher)
	if err != nil {
		t.Fatalf("NewSessionManagerWithHasher: %v", err)
	}
	rl, err := auth.NewAuthRateLimiter(auth.DefaultRateLimiterConfig())
	if err != nil {
		t.Fatalf("NewAuthRateLimiter: %v", err)
	}
	authz, err := auth.NewAuthorizer(appStore)
	if err != nil {
		t.Fatalf("NewAuthorizer: %v", err)
	}

	const trustedOrigin = "http://127.0.0.1:8080"
	handler := api.NewHandler(api.Deps{
		Store:          appStore,
		AuthStore:      appStore,
		RBACStore:      appStore,
		PasswordHasher: hasher,
		SessionManager: sessMgr,
		RateLimiter:    rl,
		Authorizer:     authz,
		AuditVerifier: api.AuditVerifierFunc(func(ctx context.Context) (audit.Report, error) {
			return audit.VerifyChain(ctx, appStore.Raw())
		}),
		Version:        "0.1.0-integration",
		Env:            "test",
		SessionTTL:     time.Hour,
		TrustedOrigins: []string{trustedOrigin},
	})

	// 1. Readiness probe (public).
	req := httptest.NewRequest(http.MethodGet, "/health/ready", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /health/ready = %d: %s", rec.Code, rec.Body.String())
	}

	// 1b. Protected endpoint rejects unauthenticated request.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/environments", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /api/v1/environments = %d, want 401", rec.Code)
	}

	// 1c. Obtain CSRF token, bootstrap initial admin + env, and log in.
	csrfCookie, csrfToken := getIntegrationCSRF(t, handler)
	const adminEmail = "admin@aegis.local"
	const adminPass = "integration-strong-passphrase-1"
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/bootstrap", strings.NewReader(`{"email":"`+adminEmail+`","password":"`+adminPass+`","environment_name":"Bootstrap Env","environment_slug":"bootstrap-env"}`))
	req.Header.Set("Origin", trustedOrigin)
	req.Header.Set("X-CSRF-Token", csrfToken)
	req.AddCookie(csrfCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/auth/bootstrap = %d: %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"email":"`+adminEmail+`","password":"`+adminPass+`"}`))
	req.Header.Set("Origin", trustedOrigin)
	req.Header.Set("X-CSRF-Token", csrfToken)
	req.AddCookie(csrfCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/auth/login = %d: %s", rec.Code, rec.Body.String())
	}
	sessCookie := extractCookieNamed(t, rec.Result().Cookies(), "aegis_session")

	// 2. Create environment (should create environment + admin membership + audit entry atomically).
	req = httptest.NewRequest(http.MethodPost, "/api/v1/environments", strings.NewReader(`{"name":"Production","slug":"production"}`))
	req.Header.Set("Origin", trustedOrigin)
	req.Header.Set("X-CSRF-Token", csrfToken)
	req.AddCookie(csrfCookie)
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/environments = %d: %s", rec.Code, rec.Body.String())
	}
	var created store.Environment
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created environment: %v", err)
	}

	// 3. Duplicate slug returns 409.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/environments", strings.NewReader(`{"name":"Production Dup","slug":"production"}`))
	req.Header.Set("Origin", trustedOrigin)
	req.Header.Set("X-CSRF-Token", csrfToken)
	req.AddCookie(csrfCookie)
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate slug status = %d, want 409", rec.Code)
	}

	// 4. Get environment by ID.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/environments/"+created.ID.String(), nil)
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET environment = %d: %s", rec.Code, rec.Body.String())
	}

	// 5. Audit listing contains environment.created.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/audit?environment_id="+created.ID.String(), nil)
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/audit = %d: %s", rec.Code, rec.Body.String())
	}
	var auditResp struct {
		Items []store.AuditEntry `json:"items"`
		Total int                `json:"total"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &auditResp); err != nil {
		t.Fatalf("unmarshal audit response: %v", err)
	}
	if auditResp.Total != 1 || auditResp.Items[0].EventType != "environment.created" {
		t.Fatalf("unexpected audit listing: %+v", auditResp)
	}

	// 6. Audit verifier validates the chain via runtime role.
	rep, err := audit.VerifyChain(ctx, appStore.Raw())
	if err != nil {
		t.Fatalf("VerifyChain error: %v", err)
	}
	if !rep.Valid || rep.TotalEntries != 4 || !rep.ChainHeadValid {
		t.Fatalf("unexpected verification report: %+v", rep)
	}
}

func TestRuntimeRolePermissionBoundaries(t *testing.T) {
	_, appStore := setupIsolatedTestDB(t)
	ctx := context.Background()

	env, err := appStore.CreateEnvironment(ctx, store.CreateEnvironmentInput{
		Name: "Boundary Env",
		Slug: "boundary-env",
	})
	if err != nil {
		t.Fatalf("create env: %v", err)
	}

	forbiddenQueries := []struct {
		name  string
		query string
	}{
		{"update audit_entries", `UPDATE audit_entries SET outcome = 'denied'`},
		{"delete audit_entries", `DELETE FROM audit_entries`},
		{"truncate audit_entries", `TRUNCATE TABLE audit_entries`},
		{"select audit_chain_heads directly", `SELECT * FROM audit_chain_heads`},
		{"update audit_chain_head_status", `UPDATE audit_chain_head_status SET last_entry_id = NULL`},
		{"ddl create table", `CREATE TABLE illegal_runtime_table (id INT)`},
		{"delete users", `DELETE FROM users`},
		{"delete environments", fmt.Sprintf(`DELETE FROM environments WHERE id = '%s'`, env.ID.String())},
	}

	for _, tc := range forbiddenQueries {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := appStore.Raw().ExecContext(ctx, tc.query); err == nil {
				t.Fatalf("expected error executing forbidden query %q as aegis_app, but it succeeded", tc.query)
			}
		})
	}
}

func TestAuditVerifierAgainstPostgres_AllScenarios(t *testing.T) {
	ctx := context.Background()

	seedEnvsAndEntries := func(t *testing.T, adminDB *sql.DB, count int) uuid.UUID {
		t.Helper()
		var envID uuid.UUID
		if err := adminDB.QueryRowContext(ctx, `INSERT INTO environments (name, slug) VALUES ('Test Env', 'test-env') RETURNING id`).Scan(&envID); err != nil {
			t.Fatalf("insert test env: %v", err)
		}
		for i := 0; i < count; i++ {
			if _, err := adminDB.ExecContext(ctx,
				`INSERT INTO audit_entries (environment_id, event_type, outcome, details) VALUES ($1, $2, 'success', $3::jsonb)`,
				envID,
				fmt.Sprintf("test.event.%d", i),
				fmt.Sprintf(`{"seq":%d}`, i),
			); err != nil {
				t.Fatalf("insert audit entry %d: %v", i, err)
			}
		}
		return envID
	}

	t.Run("empty chain", func(t *testing.T) {
		_, appStore := setupIsolatedTestDB(t)
		rep, err := audit.VerifyChain(ctx, appStore.Raw())
		if err != nil {
			t.Fatalf("VerifyChain: %v", err)
		}
		if !rep.Valid || rep.TotalEntries != 0 || !rep.ChainHeadPresent || !rep.ChainHeadValid {
			t.Fatalf("unexpected report: %+v", rep)
		}
	})

	t.Run("one-entry chain", func(t *testing.T) {
		adminDB, appStore := setupIsolatedTestDB(t)
		seedEnvsAndEntries(t, adminDB, 1)
		rep, err := audit.VerifyChain(ctx, appStore.Raw())
		if err != nil {
			t.Fatalf("VerifyChain: %v", err)
		}
		if !rep.Valid || rep.TotalEntries != 1 || rep.GenesisCount != 1 || rep.LinkedEntryCount != 1 {
			t.Fatalf("unexpected report: %+v", rep)
		}
	})

	t.Run("two-entry chain", func(t *testing.T) {
		adminDB, appStore := setupIsolatedTestDB(t)
		seedEnvsAndEntries(t, adminDB, 2)
		rep, err := audit.VerifyChain(ctx, appStore.Raw())
		if err != nil {
			t.Fatalf("VerifyChain: %v", err)
		}
		if !rep.Valid || rep.TotalEntries != 2 || rep.LinkedEntryCount != 2 {
			t.Fatalf("unexpected report: %+v", rep)
		}
	})

	t.Run("valid longer chain", func(t *testing.T) {
		adminDB, appStore := setupIsolatedTestDB(t)
		seedEnvsAndEntries(t, adminDB, 6)
		rep, err := audit.VerifyChain(ctx, appStore.Raw())
		if err != nil {
			t.Fatalf("VerifyChain: %v", err)
		}
		if !rep.Valid || rep.TotalEntries != 6 || rep.LinkedEntryCount != 6 {
			t.Fatalf("unexpected report: %+v", rep)
		}
	})

	t.Run("modified payload", func(t *testing.T) {
		adminDB, appStore := setupIsolatedTestDB(t)
		seedEnvsAndEntries(t, adminDB, 3)
		mustExec(t, adminDB, `ALTER TABLE audit_entries DISABLE TRIGGER USER`)
		mustExec(t, adminDB, `UPDATE audit_entries SET details = '{"tampered":true}'::jsonb WHERE event_type = 'test.event.1'`)
		mustExec(t, adminDB, `ALTER TABLE audit_entries ENABLE TRIGGER USER`)

		rep, err := audit.VerifyChain(ctx, appStore.Raw())
		if err != nil {
			t.Fatalf("VerifyChain: %v", err)
		}
		if rep.Valid || rep.InvalidHashes != 1 {
			t.Fatalf("expected InvalidHashes=1, got %+v", rep)
		}
	})

	t.Run("invalid hash", func(t *testing.T) {
		adminDB, appStore := setupIsolatedTestDB(t)
		seedEnvsAndEntries(t, adminDB, 2)
		mustExec(t, adminDB, `ALTER TABLE audit_entries DISABLE TRIGGER USER`)
		mustExec(t, adminDB, `UPDATE audit_entries SET entry_hash = decode(repeat('ab', 32), 'hex') WHERE event_type = 'test.event.1'`)
		mustExec(t, adminDB, `ALTER TABLE audit_entries ENABLE TRIGGER USER`)

		rep, err := audit.VerifyChain(ctx, appStore.Raw())
		if err != nil {
			t.Fatalf("VerifyChain: %v", err)
		}
		if rep.Valid || rep.InvalidHashes != 1 {
			t.Fatalf("expected InvalidHashes=1, got %+v", rep)
		}
	})

	t.Run("broken predecessor", func(t *testing.T) {
		adminDB, appStore := setupIsolatedTestDB(t)
		seedEnvsAndEntries(t, adminDB, 3)
		mustExec(t, adminDB, `ALTER TABLE audit_entries DISABLE TRIGGER USER`)
		mustExec(t, adminDB, `
			UPDATE audit_entries
			SET previous_hash = decode(repeat('ff', 32), 'hex')
			WHERE event_type = 'test.event.2'
		`)
		mustExec(t, adminDB, `
			UPDATE audit_entries
			SET entry_hash = digest(convert_to(jsonb_build_array(
				id, occurred_at, environment_id, actor_user_id, event_type,
				target_type, target_id, outcome, correlation_id, details,
				encode(previous_hash, 'hex')
			)::TEXT, 'UTF8'), 'sha256')
			WHERE event_type = 'test.event.2'
		`)
		mustExec(t, adminDB, `ALTER TABLE audit_entries ENABLE TRIGGER USER`)

		rep, err := audit.VerifyChain(ctx, appStore.Raw())
		if err != nil {
			t.Fatalf("VerifyChain: %v", err)
		}
		if rep.Valid || rep.MissingPredecessors != 1 || rep.DisconnectedEntries != 1 {
			t.Fatalf("expected MissingPredecessors=1 and DisconnectedEntries=1, got %+v", rep)
		}
	})

	t.Run("multiple genesis entries", func(t *testing.T) {
		adminDB, appStore := setupIsolatedTestDB(t)
		envID := seedEnvsAndEntries(t, adminDB, 2)
		mustExec(t, adminDB, `ALTER TABLE audit_entries DISABLE TRIGGER USER`)
		insertRawAuditRow(t, adminDB, envID, "test.genesis.extra", bytes.Repeat([]byte{0}, 32))
		mustExec(t, adminDB, `ALTER TABLE audit_entries ENABLE TRIGGER USER`)

		rep, err := audit.VerifyChain(ctx, appStore.Raw())
		if err != nil {
			t.Fatalf("VerifyChain: %v", err)
		}
		if rep.Valid || rep.GenesisCount != 2 {
			t.Fatalf("expected GenesisCount=2, got %+v", rep)
		}
	})

	t.Run("disconnected entry", func(t *testing.T) {
		adminDB, appStore := setupIsolatedTestDB(t)
		envID := seedEnvsAndEntries(t, adminDB, 2)
		mustExec(t, adminDB, `ALTER TABLE audit_entries DISABLE TRIGGER USER`)
		insertRawAuditRow(t, adminDB, envID, "test.orphan", bytes.Repeat([]byte{0xcd}, 32))
		mustExec(t, adminDB, `ALTER TABLE audit_entries ENABLE TRIGGER USER`)

		rep, err := audit.VerifyChain(ctx, appStore.Raw())
		if err != nil {
			t.Fatalf("VerifyChain: %v", err)
		}
		if rep.Valid || rep.DisconnectedEntries != 1 || rep.MissingPredecessors != 1 {
			t.Fatalf("expected DisconnectedEntries=1 and MissingPredecessors=1, got %+v", rep)
		}
	})

	t.Run("duplicate branch", func(t *testing.T) {
		adminDB, appStore := setupIsolatedTestDB(t)
		envID := seedEnvsAndEntries(t, adminDB, 2)
		var firstHash []byte
		if err := adminDB.QueryRowContext(ctx, `SELECT entry_hash FROM audit_entries WHERE event_type = 'test.event.0'`).Scan(&firstHash); err != nil {
			t.Fatalf("fetch first hash: %v", err)
		}
		mustExec(t, adminDB, `ALTER TABLE audit_entries DISABLE TRIGGER USER`)
		insertRawAuditRow(t, adminDB, envID, "test.branch", firstHash)
		mustExec(t, adminDB, `ALTER TABLE audit_entries ENABLE TRIGGER USER`)

		rep, err := audit.VerifyChain(ctx, appStore.Raw())
		if err != nil {
			t.Fatalf("VerifyChain: %v", err)
		}
		if rep.Valid || rep.DuplicateLinks != 1 || rep.DisconnectedEntries != 2 {
			t.Fatalf("expected DuplicateLinks=1 and DisconnectedEntries=2, got %+v", rep)
		}
	})

	t.Run("incorrect chain head", func(t *testing.T) {
		adminDB, appStore := setupIsolatedTestDB(t)
		seedEnvsAndEntries(t, adminDB, 3)
		mustExec(t, adminDB, `
			UPDATE audit_chain_heads
			SET last_entry_id = (SELECT id FROM audit_entries WHERE event_type = 'test.event.0'),
			    last_hash = (SELECT entry_hash FROM audit_entries WHERE event_type = 'test.event.0')
			WHERE singleton = TRUE
		`)

		rep, err := audit.VerifyChain(ctx, appStore.Raw())
		if err != nil {
			t.Fatalf("VerifyChain: %v", err)
		}
		if rep.Valid || !rep.ChainHeadPresent || rep.ChainHeadValid {
			t.Fatalf("expected ChainHeadPresent=true, ChainHeadValid=false, got %+v", rep)
		}
	})

	t.Run("missing chain head", func(t *testing.T) {
		adminDB, appStore := setupIsolatedTestDB(t)
		seedEnvsAndEntries(t, adminDB, 2)
		mustExec(t, adminDB, `DELETE FROM audit_chain_heads`)

		rep, err := audit.VerifyChain(ctx, appStore.Raw())
		if err != nil {
			t.Fatalf("VerifyChain: %v", err)
		}
		if rep.Valid || rep.ChainHeadPresent || rep.ChainHeadValid {
			t.Fatalf("expected ChainHeadPresent=false, ChainHeadValid=false, got %+v", rep)
		}
	})
}

func insertRawAuditRow(t *testing.T, db *sql.DB, envID uuid.UUID, eventType string, prevHash []byte) {
	t.Helper()
	mustExec(t, db, `
		WITH candidate AS (
			SELECT
				uuidv7() AS id,
				clock_timestamp() AS occurred_at,
				$1::uuid AS environment_id,
				NULL::uuid AS actor_user_id,
				$2::text AS event_type,
				NULL::text AS target_type,
				NULL::text AS target_id,
				'success'::text AS outcome,
				NULL::uuid AS correlation_id,
				'{}'::jsonb AS details,
				$3::bytea AS previous_hash
		)
		INSERT INTO audit_entries (
			id, occurred_at, environment_id, actor_user_id, event_type,
			target_type, target_id, outcome, correlation_id, details,
			previous_hash, entry_hash
		)
		SELECT
			id, occurred_at, environment_id, actor_user_id, event_type,
			target_type, target_id, outcome, correlation_id, details,
			previous_hash,
			digest(convert_to(jsonb_build_array(
				id, occurred_at, environment_id, actor_user_id, event_type,
				target_type, target_id, outcome, correlation_id, details,
				encode(previous_hash, 'hex')
			)::TEXT, 'UTF8'), 'sha256')
		FROM candidate
	`, envID, eventType, prevHash)
}

func mustExec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(context.Background(), query, args...); err != nil {
		t.Fatalf("exec %q failed: %v", query, err)
	}
}
