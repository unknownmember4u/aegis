//go:build integration

package integration_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/unknownmember4u/aegis/internal/api"
	"github.com/unknownmember4u/aegis/internal/audit"
	"github.com/unknownmember4u/aegis/internal/auth"
	"github.com/unknownmember4u/aegis/internal/store"
)

func getIntegrationCSRF(t *testing.T, handler http.Handler) (*http.Cookie, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/csrf", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/auth/csrf = %d: %s", rec.Code, rec.Body.String())
	}
	var payload struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal csrf response: %v", err)
	}
	return extractCookieNamed(t, rec.Result().Cookies(), "aegis_csrf"), payload.CSRFToken
}

func extractCookieNamed(t *testing.T, cookies []*http.Cookie, name string) *http.Cookie {
	t.Helper()
	for _, c := range cookies {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("missing cookie %q", name)
	return nil
}

func newIntegrationHTTPHandler(t *testing.T, appStore *store.DB, rlCfg auth.RateLimiterConfig, logBuf *bytes.Buffer) http.Handler {
	t.Helper()
	hasher, err := auth.NewPasswordHasher(auth.DefaultArgon2Params(), auth.DefaultArgon2MaxConcurrent)
	if err != nil {
		t.Fatalf("NewPasswordHasher: %v", err)
	}
	sessMgr, err := auth.NewSessionManagerWithHasher(appStore, time.Hour, hasher)
	if err != nil {
		t.Fatalf("NewSessionManagerWithHasher: %v", err)
	}
	rl, err := auth.NewAuthRateLimiter(rlCfg)
	if err != nil {
		t.Fatalf("NewAuthRateLimiter: %v", err)
	}
	authz, err := auth.NewAuthorizer(appStore)
	if err != nil {
		t.Fatalf("NewAuthorizer: %v", err)
	}
	var logger *slog.Logger
	if logBuf != nil {
		logger = slog.New(slog.NewJSONHandler(logBuf, nil))
	}
	return api.NewHandler(api.Deps{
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
		Logger:         logger,
		Version:        "0.2.0-integration",
		Env:            "test",
		SessionTTL:     time.Hour,
		CookieSecure:   false,
		TrustedOrigins: []string{"http://127.0.0.1:8080"},
	})
}

func TestHTTPAuthBootstrapConcurrencySessionLifecycleAndRBAC(t *testing.T) {
	adminDB, appStore := setupIsolatedTestDB(t)
	ctx := context.Background()
	var logBuf bytes.Buffer

	handler := newIntegrationHTTPHandler(t, appStore, auth.RateLimiterConfig{
		IPMaxAttempts:    30,
		IPWindow:         time.Minute,
		EmailMaxAttempts: 5,
		EmailWindow:      time.Minute,
		MaxEntries:       200,
	}, &logBuf)

	const trustedOrigin = "http://127.0.0.1:8080"
	const adminPass = "correct-horse-battery-staple-77"
	csrfCookie, csrfToken := getIntegrationCSRF(t, handler)

	// 1. Concurrent HTTP bootstrap attempts: exactly 1 succeeds (201), others get 409.
	const workers = 6
	start := make(chan struct{})
	var wg sync.WaitGroup
	codes := make(chan int, workers)
	winners := make(chan store.BootstrapAdminResult, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			body := fmt.Sprintf(
				`{"email":"boot-%d@aegis.local","password":"%s","environment_name":"Primary","environment_slug":"primary"}`,
				idx, adminPass,
			)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/bootstrap", strings.NewReader(body))
			req.RemoteAddr = fmt.Sprintf("192.0.2.%d:1234", idx+10)
			req.Header.Set("Origin", trustedOrigin)
			req.Header.Set("X-CSRF-Token", csrfToken)
			req.AddCookie(csrfCookie)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			codes <- rec.Code
			if rec.Code == http.StatusCreated {
				var res store.BootstrapAdminResult
				if err := json.Unmarshal(rec.Body.Bytes(), &res); err == nil {
					winners <- res
				}
			}
		}(i)
	}
	close(start)
	wg.Wait()
	close(codes)
	close(winners)

	createdCount, conflictCount := 0, 0
	for c := range codes {
		switch c {
		case http.StatusCreated:
			createdCount++
		case http.StatusConflict:
			conflictCount++
		default:
			t.Fatalf("unexpected concurrent bootstrap status: %d", c)
		}
	}
	if createdCount != 1 || conflictCount != workers-1 {
		t.Fatalf("concurrent bootstrap results: created=%d conflict=%d, want 1 and %d", createdCount, conflictCount, workers-1)
	}
	winner := <-winners

	// 2. Login succeeds, sets HttpOnly SameSite=Lax cookie, stores only SHA-256 hash in PostgreSQL.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(
		fmt.Sprintf(`{"email":"%s","password":"%s"}`, winner.User.Email, adminPass),
	))
	req.RemoteAddr = "198.51.100.10:2222"
	req.Header.Set("Origin", trustedOrigin)
	req.Header.Set("X-CSRF-Token", csrfToken)
	req.AddCookie(csrfCookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/auth/login = %d: %s", rec.Code, rec.Body.String())
	}
	sessCookie := extractCookieNamed(t, rec.Result().Cookies(), "aegis_session")
	if !sessCookie.HttpOnly || sessCookie.SameSite != http.SameSiteLaxMode || sessCookie.Path != "/" {
		t.Fatalf("unexpected session cookie flags: %+v", sessCookie)
	}
	if strings.Contains(rec.Body.String(), sessCookie.Value) {
		t.Fatal("login JSON leaked raw session token")
	}

	// Verify DB holds only SHA-256 digest (not raw token).
	var storedHashLen int
	if err := adminDB.QueryRowContext(ctx, `SELECT octet_length(token_hash) FROM sessions WHERE user_id = $1`, winner.User.ID).Scan(&storedHashLen); err != nil {
		t.Fatalf("query sessions.token_hash length: %v", err)
	}
	if storedHashLen != sha256.Size {
		t.Fatalf("stored token_hash length = %d, want 32", storedHashLen)
	}

	// 3. Provision a second user with viewer membership on Primary env, plus a second env owned by another admin.
	hasher, _ := auth.NewPasswordHasher(auth.DefaultArgon2Params(), 2)
	viewerPassHash, _ := hasher.Hash(ctx, adminPass)
	viewerUser, err := appStore.CreateUser(ctx, store.CreateUserInput{
		Email:        "viewer@aegis.local",
		PasswordHash: viewerPassHash,
		ActorUserID:  &winner.User.ID,
	})
	if err != nil {
		t.Fatalf("CreateUser viewer: %v", err)
	}
	if _, err := appStore.UpsertEnvironmentMembership(ctx, store.UpsertMembershipInput{
		UserID:        viewerUser.ID,
		EnvironmentID: winner.Environment.ID,
		Role:          store.RoleViewer,
		ActorUserID:   &winner.User.ID,
	}); err != nil {
		t.Fatalf("UpsertEnvironmentMembership viewer: %v", err)
	}
	otherAdmin, _ := appStore.CreateUser(ctx, store.CreateUserInput{
		Email:        "other-admin@aegis.local",
		PasswordHash: viewerPassHash,
		ActorUserID:  &winner.User.ID,
	})
	otherEnv, _, err := appStore.CreateEnvironmentWithAdmin(ctx, store.CreateEnvironmentWithAdminInput{
		Name:          "Isolated Env",
		Slug:          "isolated-env",
		CreatorUserID: otherAdmin.ID,
	})
	if err != nil {
		t.Fatalf("CreateEnvironmentWithAdmin otherEnv: %v", err)
	}

	// Viewer logs in.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"email":"viewer@aegis.local","password":"`+adminPass+`"}`))
	req.RemoteAddr = "198.51.100.20:3333"
	req.Header.Set("Origin", trustedOrigin)
	req.Header.Set("X-CSRF-Token", csrfToken)
	req.AddCookie(csrfCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("viewer login = %d: %s", rec.Code, rec.Body.String())
	}
	viewerCookie := extractCookieNamed(t, rec.Result().Cookies(), "aegis_session")

	// 4. Viewer cannot create an environment (403) and cannot access Isolated Env (403).
	req = httptest.NewRequest(http.MethodPost, "/api/v1/environments", strings.NewReader(`{"name":"Denied","slug":"denied"}`))
	req.Header.Set("Origin", trustedOrigin)
	req.Header.Set("X-CSRF-Token", csrfToken)
	req.AddCookie(csrfCookie)
	req.AddCookie(viewerCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer POST /environments = %d, want 403", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/environments/"+otherEnv.ID.String(), nil)
	req.AddCookie(viewerCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer GET otherEnv = %d, want 403", rec.Code)
	}

	// 5. Logout revokes session and clears cookie; subsequent /auth/me returns 401.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	req.Header.Set("Origin", trustedOrigin)
	req.Header.Set("X-CSRF-Token", csrfToken)
	req.AddCookie(csrfCookie)
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("logout = %d: %s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("post-logout /auth/me = %d, want 401", rec.Code)
	}

	// 6. Rate limiting triggers 429 on repeated logins (1 earlier successful login + 4 failed = 5 EmailMaxAttempts; 6th returns 429).
	for i := 0; i < 4; i++ {
		req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"email":"viewer@aegis.local","password":"wrong-password-123"}`))
		req.RemoteAddr = fmt.Sprintf("203.0.113.%d:4444", i+1)
		req.Header.Set("Origin", trustedOrigin)
		req.Header.Set("X-CSRF-Token", csrfToken)
		req.AddCookie(csrfCookie)
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("failed login attempt %d = %d, want 401", i, rec.Code)
		}
	}
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"email":"viewer@aegis.local","password":"wrong-password-123"}`))
	req.RemoteAddr = "203.0.113.99:4444"
	req.Header.Set("Origin", trustedOrigin)
	req.Header.Set("X-CSRF-Token", csrfToken)
	req.AddCookie(csrfCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("6th login attempt = %d, want 429", rec.Code)
	}

	// 6b. Expired session in PostgreSQL fails closed with 401.
	mustExec(t, adminDB, `UPDATE sessions SET expires_at = created_at + interval '1 millisecond' WHERE user_id = $1 AND revoked_at IS NULL`, viewerUser.ID)
	time.Sleep(10 * time.Millisecond)
	req = httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.AddCookie(viewerCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expired PostgreSQL session /auth/me = %d, want 401", rec.Code)
	}

	// 7. Logs never leaked credentials or tokens.
	logs := logBuf.String()
	for _, secret := range []string{adminPass, sessCookie.Value, viewerCookie.Value, csrfToken} {
		if strings.Contains(logs, secret) {
			t.Fatalf("HTTP access logs leaked secret %q", secret)
		}
	}

	// 8. Audit hash chain remains valid end-to-end.
	rep, err := audit.VerifyChain(ctx, appStore.Raw())
	if err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	if !rep.Valid || !rep.ChainHeadValid {
		t.Fatalf("audit chain invalid after HTTP auth/RBAC flow: %+v", rep)
	}
}

func doIntegrationCSRFJSON(handler http.Handler, method, path, body, trustedOrigin string, sessCookie, csrfCookie *http.Cookie, csrfToken string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = "198.51.100.77:5555"
	req.Header.Set("Origin", trustedOrigin)
	req.Header.Set("X-CSRF-Token", csrfToken)
	req.AddCookie(csrfCookie)
	if sessCookie != nil {
		req.AddCookie(sessCookie)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func loginIntegrationUser(t *testing.T, handler http.Handler, email, password, trustedOrigin string, csrfCookie *http.Cookie, csrfToken string) *http.Cookie {
	t.Helper()
	body := fmt.Sprintf(`{"email":%q,"password":%q}`, email, password)
	rec := doIntegrationCSRFJSON(handler, http.MethodPost, "/api/v1/auth/login", body, trustedOrigin, nil, csrfCookie, csrfToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("login %s = %d: %s", email, rec.Code, rec.Body.String())
	}
	return extractCookieNamed(t, rec.Result().Cookies(), "aegis_session")
}

func TestHTTPMembershipOrgRolesAndStrictSeparation(t *testing.T) {
	_, appStore := setupIsolatedTestDB(t)
	ctx := context.Background()
	var logBuf bytes.Buffer

	handler := newIntegrationHTTPHandler(t, appStore, auth.RateLimiterConfig{
		IPMaxAttempts:    60,
		IPWindow:         time.Minute,
		EmailMaxAttempts: 20,
		EmailWindow:      time.Minute,
		MaxEntries:       200,
	}, &logBuf)

	const trustedOrigin = "http://127.0.0.1:8080"
	const pass = "correct-horse-battery-staple-88"
	csrfCookie, csrfToken := getIntegrationCSRF(t, handler)

	// 1. Bootstrap initial org_admin + Primary env.
	rec := doIntegrationCSRFJSON(handler, http.MethodPost, "/api/v1/auth/bootstrap",
		fmt.Sprintf(`{"email":"orgadmin@aegis.local","password":%q,"environment_name":"Primary","environment_slug":"primary"}`, pass),
		trustedOrigin, nil, csrfCookie, csrfToken)
	if rec.Code != http.StatusCreated {
		t.Fatalf("bootstrap = %d: %s", rec.Code, rec.Body.String())
	}
	var boot store.BootstrapAdminResult
	if err := json.Unmarshal(rec.Body.Bytes(), &boot); err != nil {
		t.Fatalf("unmarshal bootstrap: %v", err)
	}
	orgAdminCookie := loginIntegrationUser(t, handler, "orgadmin@aegis.local", pass, trustedOrigin, csrfCookie, csrfToken)

	// 2. Provision two users via HTTP POST /api/v1/users.
	rec = doIntegrationCSRFJSON(handler, http.MethodPost, "/api/v1/users",
		fmt.Sprintf(`{"email":"secadmin@aegis.local","password":%q}`, pass),
		trustedOrigin, orgAdminCookie, csrfCookie, csrfToken)
	if rec.Code != http.StatusCreated {
		t.Fatalf("provision secadmin = %d: %s", rec.Code, rec.Body.String())
	}
	var secAdmin store.User
	if err := json.Unmarshal(rec.Body.Bytes(), &secAdmin); err != nil {
		t.Fatalf("unmarshal secAdmin: %v", err)
	}
	if secAdmin.OrgRole != store.OrgRoleMember {
		t.Fatalf("provisioned secAdmin org_role = %q, want member", secAdmin.OrgRole)
	}

	rec = doIntegrationCSRFJSON(handler, http.MethodPost, "/api/v1/users",
		fmt.Sprintf(`{"email":"worker@aegis.local","password":%q}`, pass),
		trustedOrigin, orgAdminCookie, csrfCookie, csrfToken)
	if rec.Code != http.StatusCreated {
		t.Fatalf("provision worker = %d: %s", rec.Code, rec.Body.String())
	}
	var worker store.User
	if err := json.Unmarshal(rec.Body.Bytes(), &worker); err != nil {
		t.Fatalf("unmarshal worker: %v", err)
	}

	// 3. org_admin creates Secondary env, assigns secadmin as env admin, and removes self from Secondary.
	rec = doIntegrationCSRFJSON(handler, http.MethodPost, "/api/v1/environments",
		`{"name":"Secondary","slug":"secondary"}`,
		trustedOrigin, orgAdminCookie, csrfCookie, csrfToken)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create secondary env = %d: %s", rec.Code, rec.Body.String())
	}
	var secondaryEnv store.Environment
	if err := json.Unmarshal(rec.Body.Bytes(), &secondaryEnv); err != nil {
		t.Fatalf("unmarshal secondaryEnv: %v", err)
	}

	rec = doIntegrationCSRFJSON(handler, http.MethodPut,
		fmt.Sprintf("/api/v1/environments/%s/memberships/%s", secondaryEnv.ID, secAdmin.ID),
		`{"role":"admin"}`, trustedOrigin, orgAdminCookie, csrfCookie, csrfToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("assign secadmin on secondary = %d: %s", rec.Code, rec.Body.String())
	}
	rec = doIntegrationCSRFJSON(handler, http.MethodDelete,
		fmt.Sprintf("/api/v1/environments/%s/memberships/%s", secondaryEnv.ID, boot.User.ID),
		"", trustedOrigin, orgAdminCookie, csrfCookie, csrfToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("remove orgadmin from secondary = %d: %s", rec.Code, rec.Body.String())
	}

	// 4. Verify strict separation: org_admin without Secondary membership gets 403 on Secondary memberships.
	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/v1/environments/%s/memberships", secondaryEnv.ID), nil)
	req.AddCookie(orgAdminCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("org_admin without membership GET secondary memberships = %d, want 403", rec.Code)
	}

	// 5. Log in as secadmin (env admin on Secondary, org_role=member): denied all org endpoints and Primary env!
	secAdminCookie := loginIntegrationUser(t, handler, "secadmin@aegis.local", pass, trustedOrigin, csrfCookie, csrfToken)

	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/v1/environments", `{"name":"Denied","slug":"denied"}`},
		{http.MethodPost, "/api/v1/users", fmt.Sprintf(`{"email":"denied@aegis.local","password":%q}`, pass)},
		{http.MethodPut, fmt.Sprintf("/api/v1/users/%s/org-role", worker.ID), `{"org_role":"org_admin"}`},
		{http.MethodGet, "/api/v1/audit/verify", ""},
		{http.MethodGet, fmt.Sprintf("/api/v1/environments/%s/memberships", boot.Environment.ID), ""},
	} {
		if tc.method == http.MethodGet {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			req.AddCookie(secAdminCookie)
			rec = httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
		} else {
			rec = doIntegrationCSRFJSON(handler, tc.method, tc.path, tc.body, trustedOrigin, secAdminCookie, csrfCookie, csrfToken)
		}
		if rec.Code != http.StatusForbidden {
			t.Fatalf("env-only admin %s %s = %d, want 403", tc.method, tc.path, rec.Code)
		}
	}

	// 6. secadmin manages worker membership in Secondary: assign -> update -> get -> list -> delete; last admin blocked.
	rec = doIntegrationCSRFJSON(handler, http.MethodPut,
		fmt.Sprintf("/api/v1/environments/%s/memberships/%s", secondaryEnv.ID, worker.ID),
		`{"role":"operator"}`, trustedOrigin, secAdminCookie, csrfCookie, csrfToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("secadmin assign operator = %d: %s", rec.Code, rec.Body.String())
	}
	rec = doIntegrationCSRFJSON(handler, http.MethodPut,
		fmt.Sprintf("/api/v1/environments/%s/memberships/%s", secondaryEnv.ID, worker.ID),
		`{"role":"approver"}`, trustedOrigin, secAdminCookie, csrfCookie, csrfToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("secadmin update approver = %d: %s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/v1/environments/%s/memberships/%s", secondaryEnv.ID, worker.ID), nil)
	req.AddCookie(secAdminCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("secadmin GET single membership = %d: %s", rec.Code, rec.Body.String())
	}
	rec = doIntegrationCSRFJSON(handler, http.MethodPut,
		fmt.Sprintf("/api/v1/environments/%s/memberships/%s", secondaryEnv.ID, secAdmin.ID),
		`{"role":"viewer"}`, trustedOrigin, secAdminCookie, csrfCookie, csrfToken)
	if rec.Code != http.StatusConflict {
		t.Fatalf("demote last env admin = %d, want 409", rec.Code)
	}
	rec = doIntegrationCSRFJSON(handler, http.MethodDelete,
		fmt.Sprintf("/api/v1/environments/%s/memberships/%s", secondaryEnv.ID, worker.ID),
		"", trustedOrigin, secAdminCookie, csrfCookie, csrfToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("secadmin delete worker membership = %d: %s", rec.Code, rec.Body.String())
	}

	// 7. Concurrent HTTP org-role demotion protection after promoting worker to org_admin.
	rec = doIntegrationCSRFJSON(handler, http.MethodPut,
		fmt.Sprintf("/api/v1/users/%s/org-role", worker.ID),
		`{"org_role":"org_admin"}`, trustedOrigin, orgAdminCookie, csrfCookie, csrfToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("promote worker to org_admin = %d: %s", rec.Code, rec.Body.String())
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	codes := make(chan int, 2)
	for _, uid := range []string{boot.User.ID.String(), worker.ID.String()} {
		wg.Add(1)
		go func(target string) {
			defer wg.Done()
			<-start
			resp := doIntegrationCSRFJSON(handler, http.MethodPut,
				fmt.Sprintf("/api/v1/users/%s/org-role", target),
				`{"org_role":"member"}`, trustedOrigin, orgAdminCookie, csrfCookie, csrfToken)
			codes <- resp.Code
		}(uid)
	}
	close(start)
	wg.Wait()
	close(codes)

	okCount, conflictCount := 0, 0
	for c := range codes {
		switch c {
		case http.StatusOK:
			okCount++
		case http.StatusConflict:
			conflictCount++
		default:
			t.Fatalf("unexpected concurrent HTTP org-role demote status %d", c)
		}
	}
	if okCount != 1 || conflictCount != 1 {
		t.Fatalf("concurrent HTTP org_admin demote: ok=%d conflict=%d, want 1 and 1", okCount, conflictCount)
	}

	// Verify audit chain via HTTP as remaining org_admin (if boot was demoted, log in as worker instead).
	verifyCookie := orgAdminCookie
	req = httptest.NewRequest(http.MethodGet, "/api/v1/audit/verify", nil)
	req.AddCookie(verifyCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code == http.StatusForbidden {
		verifyCookie = loginIntegrationUser(t, handler, "worker@aegis.local", pass, trustedOrigin, csrfCookie, csrfToken)
		req = httptest.NewRequest(http.MethodGet, "/api/v1/audit/verify", nil)
		req.AddCookie(verifyCookie)
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("org_admin GET /api/v1/audit/verify = %d: %s", rec.Code, rec.Body.String())
	}

	var denCount int
	if err := appStore.Raw().QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_entries WHERE event_type = 'authorization.denied'`).Scan(&denCount); err != nil {
		t.Fatalf("count authorization.denied audit rows: %v", err)
	}
	if denCount < 6 {
		t.Fatalf("authorization.denied audit rows = %d, want at least 6", denCount)
	}

	rep, err := audit.VerifyChain(ctx, appStore.Raw())
	if err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	if !rep.Valid || !rep.ChainHeadValid {
		t.Fatalf("audit chain invalid after Phase B3 integration flow: %+v", rep)
	}
}
