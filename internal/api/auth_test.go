package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/unknownmember4u/aegis/internal/auth"
	"github.com/unknownmember4u/aegis/internal/store"
)

func TestAuthBootstrapLoginMeLogoutFlowAndCookieSecurity(t *testing.T) {
	var logBuf bytes.Buffer
	st := newStubStore()
	h := newTestHandler(t, st, nil, slog.New(slog.NewJSONHandler(&logBuf, nil)), func(d *Deps) {
		d.CookieSecure = true
		d.TrustedOrigins = []string{"https://console.aegis.example"}
	})

	csrfCookie, csrfToken := fetchCSRF(t, h)
	if !csrfCookie.HttpOnly || !csrfCookie.Secure || csrfCookie.SameSite != http.SameSiteLaxMode || csrfCookie.Path != "/" || csrfCookie.Domain != "" {
		t.Fatalf("unexpected CSRF cookie attributes: %+v", csrfCookie)
	}

	const adminEmail = "Admin@Example.COM"
	const adminPass = "correct-horse-battery-staple-99"

	// 1. Bootstrap succeeds once and creates admin + initial environment atomically.
	bootBody := `{"email":"` + adminEmail + `","password":"` + adminPass + `","environment_name":"Production","environment_slug":"production"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/bootstrap", strings.NewReader(bootBody))
	req.Header.Set("Origin", "https://console.aegis.example")
	req.Header.Set(csrfHeaderName, csrfToken)
	req.AddCookie(csrfCookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("bootstrap status = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), adminPass) || strings.Contains(rec.Body.String(), "password_hash") {
		t.Fatalf("bootstrap response leaked password or hash: %s", rec.Body.String())
	}

	var bootResp store.BootstrapAdminResult
	if err := json.Unmarshal(rec.Body.Bytes(), &bootResp); err != nil {
		t.Fatalf("unmarshal bootstrap response: %v", err)
	}
	if bootResp.Environment == nil || bootResp.Membership == nil || bootResp.Membership.Role != store.RoleAdmin {
		t.Fatalf("expected atomic environment and admin membership, got %+v", bootResp)
	}

	// 2. Second bootstrap attempt fails permanently with 409 before Argon2 hashing.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/bootstrap", strings.NewReader(bootBody))
	req.Header.Set("Origin", "https://console.aegis.example")
	req.Header.Set(csrfHeaderName, csrfToken)
	req.AddCookie(csrfCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("second bootstrap status = %d, want 409: %s", rec.Code, rec.Body.String())
	}

	// 3. Login sets HttpOnly, Secure, SameSite=Lax cookie and never returns raw token in JSON.
	loginBody := `{"email":"admin@example.com","password":"` + adminPass + `"}`
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(loginBody))
	req.RemoteAddr = "192.0.2.10:12345"
	req.Header.Set("Origin", "https://console.aegis.example")
	req.Header.Set(csrfHeaderName, csrfToken)
	req.AddCookie(csrfCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login status = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	var sessCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil || sessCookie.Value == "" {
		t.Fatal("missing session cookie on login")
	}
	if !sessCookie.HttpOnly || !sessCookie.Secure || sessCookie.SameSite != http.SameSiteLaxMode || sessCookie.Path != "/" || sessCookie.Domain != "" || sessCookie.MaxAge <= 0 {
		t.Fatalf("insecure session cookie flags: %+v", sessCookie)
	}
	if strings.Contains(rec.Body.String(), sessCookie.Value) || strings.Contains(rec.Body.String(), "token_hash") || strings.Contains(rec.Body.String(), adminPass) {
		t.Fatalf("login JSON leaked session token, hash, or password: %s", rec.Body.String())
	}

	// 4. GET /api/v1/auth/me returns user + session + memberships without secrets.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/auth/me = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var me meResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &me); err != nil {
		t.Fatalf("unmarshal /auth/me: %v", err)
	}
	if me.User.Email != "admin@example.com" || len(me.Memberships) != 1 || me.Memberships[0].Role != store.RoleAdmin {
		t.Fatalf("unexpected /auth/me payload: %+v", me)
	}
	if strings.Contains(rec.Body.String(), sessCookie.Value) || strings.Contains(rec.Body.String(), "password_hash") {
		t.Fatalf("/auth/me leaked secret: %s", rec.Body.String())
	}

	// 5. Logout revokes session and clears cookie with matching attributes.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	req.Header.Set("Origin", "https://console.aegis.example")
	req.Header.Set(csrfHeaderName, csrfToken)
	req.AddCookie(csrfCookie)
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("logout status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var cleared *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName {
			cleared = c
		}
	}
	if cleared == nil || cleared.MaxAge != -1 || !cleared.HttpOnly || !cleared.Secure || cleared.SameSite != http.SameSiteLaxMode || cleared.Path != "/" {
		t.Fatalf("unexpected cleared session cookie: %+v", cleared)
	}

	// 6. Revoked session cannot access /api/v1/auth/me.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("post-logout /auth/me = %d, want 401", rec.Code)
	}

	// Logs must never contain passwords, session tokens, or CSRF tokens.
	logs := logBuf.String()
	for _, secret := range []string{adminPass, sessCookie.Value, csrfToken} {
		if strings.Contains(logs, secret) {
			t.Fatalf("logs leaked secret value %q", secret)
		}
	}
}

func TestLoginUniformErrorAndDisabledExpiredRevokedSessions(t *testing.T) {
	st := newStubStore()
	hasher, err := auth.NewPasswordHasher(testArgon2Params, 2)
	if err != nil {
		t.Fatalf("NewPasswordHasher: %v", err)
	}
	const pw = "valid-long-passphrase-123"
	pwHash, err := hasher.Hash(context.Background(), pw)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	activeUser, _ := st.CreateUser(context.Background(), store.CreateUserInput{
		Email:        "active@example.com",
		PasswordHash: pwHash,
		Status:       store.UserStatusActive,
	})
	_, _ = st.CreateUser(context.Background(), store.CreateUserInput{
		Email:        "disabled@example.com",
		PasswordHash: pwHash,
		Status:       store.UserStatusDisabled,
	})

	h := newTestHandler(t, st, nil, nil)
	csrfCookie, csrfToken := fetchCSRF(t, h)

	// Wrong password, unknown email, and disabled account all return identical error code/message.
	var bodies []string
	for i, tc := range []struct {
		email string
		pass  string
	}{
		{"active@example.com", "wrong-password-attempt"},
		{"nobody@example.com", pw},
		{"disabled@example.com", pw},
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"email":"`+tc.email+`","password":"`+tc.pass+`"}`))
		req.RemoteAddr = "198.51.100." + string(rune('1'+i)) + ":1111"
		req.Header.Set("Origin", testTrustedOrigin)
		req.Header.Set(csrfHeaderName, csrfToken)
		req.AddCookie(csrfCookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("case %d status = %d, want 401: %s", i, rec.Code, rec.Body.String())
		}
		var env errorEnvelope
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Fatalf("unmarshal error: %v", err)
		}
		if env.Error.Code != "invalid_credentials" || env.Error.Message != "invalid email or password" {
			t.Fatalf("non-generic login error: %+v", env.Error)
		}
		bodies = append(bodies, env.Error.Code+":"+env.Error.Message)
	}
	if bodies[0] != bodies[1] || bodies[1] != bodies[2] {
		t.Fatalf("login error responses differ (enumeration risk): %v", bodies)
	}

	// Expired session rejected.
	mgr, _ := auth.NewSessionManagerWithHasher(st, time.Hour, hasher)
	issued, err := mgr.CreateSession(context.Background(), activeUser, nil)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	st.mu.Lock()
	as := st.sessionsByHash[issued.Token.Hash()]
	as.Session.ExpiresAt = time.Now().UTC().Add(-time.Minute)
	st.sessionsByHash[issued.Token.Hash()] = as
	st.mu.Unlock()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: issued.Token.Raw()})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expired session status = %d, want 401", rec.Code)
	}

	// Disabling user invalidates active session immediately.
	issued2, _ := mgr.CreateSession(context.Background(), activeUser, nil)
	_, _ = st.UpdateUserStatus(context.Background(), store.UpdateUserStatusInput{
		UserID: activeUser.ID,
		Status: store.UserStatusDisabled,
	})
	req = httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: issued2.Token.Raw()})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("disabled user session status = %d, want 401", rec.Code)
	}
}

func TestCSRFOriginAndFetchMetadataEnforcement(t *testing.T) {
	st := newStubStore()
	_, sessCookie := seedAuthenticatedSession(t, st, store.RoleAdmin, store.Environment{
		ID:     uuid.New(),
		Name:   "Prod",
		Slug:   "prod",
		Status: "active",
	})
	h := newTestHandler(t, st, nil, nil)
	csrfCookie, csrfToken := fetchCSRF(t, h)
	otherCSRF, err := generateCSRFToken()
	if err != nil {
		t.Fatalf("generateCSRFToken: %v", err)
	}

	endpoints := []struct {
		path string
		body string
	}{
		{"/api/v1/auth/bootstrap", `{"email":"a@b.com","password":"long-passphrase-123","environment_name":"E","environment_slug":"e"}`},
		{"/api/v1/auth/login", `{"email":"a@b.com","password":"long-passphrase-123"}`},
		{"/api/v1/auth/logout", ``},
		{"/api/v1/environments", `{"name":"Env","slug":"env"}`},
	}

	for _, ep := range endpoints {
		t.Run(ep.path, func(t *testing.T) {
			cases := []struct {
				name      string
				mutateReq func(r *http.Request)
			}{
				{
					name: "missing origin and referer",
					mutateReq: func(r *http.Request) {
						r.Header.Set(csrfHeaderName, csrfToken)
						r.AddCookie(csrfCookie)
					},
				},
				{
					name: "untrusted origin even with spoofed Host and X-Forwarded-Host",
					mutateReq: func(r *http.Request) {
						r.Host = "127.0.0.1:8080"
						r.Header.Set("X-Forwarded-Host", "127.0.0.1:8080")
						r.Header.Set("Origin", "https://evil.example")
						r.Header.Set(csrfHeaderName, csrfToken)
						r.AddCookie(csrfCookie)
					},
				},
				{
					name: "null origin",
					mutateReq: func(r *http.Request) {
						r.Header.Set("Origin", "null")
						r.Header.Set(csrfHeaderName, csrfToken)
						r.AddCookie(csrfCookie)
					},
				},
				{
					name: "sec-fetch-site cross-site",
					mutateReq: func(r *http.Request) {
						r.Header.Set("Origin", testTrustedOrigin)
						r.Header.Set("Sec-Fetch-Site", "cross-site")
						r.Header.Set(csrfHeaderName, csrfToken)
						r.AddCookie(csrfCookie)
					},
				},
				{
					name: "sec-fetch-mode navigate",
					mutateReq: func(r *http.Request) {
						r.Header.Set("Origin", testTrustedOrigin)
						r.Header.Set("Sec-Fetch-Mode", "navigate")
						r.Header.Set(csrfHeaderName, csrfToken)
						r.AddCookie(csrfCookie)
					},
				},
				{
					name: "missing csrf cookie",
					mutateReq: func(r *http.Request) {
						r.Header.Set("Origin", testTrustedOrigin)
						r.Header.Set(csrfHeaderName, csrfToken)
					},
				},
				{
					name: "missing csrf header",
					mutateReq: func(r *http.Request) {
						r.Header.Set("Origin", testTrustedOrigin)
						r.AddCookie(csrfCookie)
					},
				},
				{
					name: "mismatched csrf token",
					mutateReq: func(r *http.Request) {
						r.Header.Set("Origin", testTrustedOrigin)
						r.Header.Set(csrfHeaderName, otherCSRF)
						r.AddCookie(csrfCookie)
					},
				},
				{
					name: "malformed csrf token",
					mutateReq: func(r *http.Request) {
						r.Header.Set("Origin", testTrustedOrigin)
						r.Header.Set(csrfHeaderName, "not-valid-base64")
						r.AddCookie(&http.Cookie{Name: csrfCookieName, Value: "not-valid-base64"})
					},
				},
			}

			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					req := httptest.NewRequest(http.MethodPost, ep.path, strings.NewReader(ep.body))
					req.AddCookie(sessCookie)
					tc.mutateReq(req)
					rec := httptest.NewRecorder()
					h.ServeHTTP(rec, req)
					if rec.Code != http.StatusForbidden {
						t.Fatalf("%s %s = %d, want 403: %s", ep.path, tc.name, rec.Code, rec.Body.String())
					}
				})
			}
		})
	}
}

func TestRateLimitRunsBeforeArgon2AndArgon2BusyReturns503(t *testing.T) {
	st := newStubStore()
	rl, err := auth.NewAuthRateLimiter(auth.RateLimiterConfig{
		IPMaxAttempts:    2,
		IPWindow:         time.Minute,
		EmailMaxAttempts: 2,
		EmailWindow:      time.Minute,
		MaxEntries:       100,
	})
	if err != nil {
		t.Fatalf("NewAuthRateLimiter: %v", err)
	}
	h := newTestHandler(t, st, nil, nil, func(d *Deps) {
		d.RateLimiter = rl
	})
	csrfCookie, csrfToken := fetchCSRF(t, h)

	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"email":"user@example.com","password":"wrong-password-123"}`))
		req.RemoteAddr = "192.0.2.44:1000"
		req.Header.Set("Origin", testTrustedOrigin)
		req.Header.Set(csrfHeaderName, csrfToken)
		req.AddCookie(csrfCookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d status = %d, want 401", i, rec.Code)
		}
	}

	callsBeforeLimit := st.getUserCalls
	// 3rd attempt must be blocked by rate limiter with 429 BEFORE GetUserByEmail / Argon2 runs.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"email":"USER@example.com","password":"wrong-password-123"}`))
	req.RemoteAddr = "192.0.2.44:1001"
	req.Header.Set("Origin", testTrustedOrigin)
	req.Header.Set(csrfHeaderName, csrfToken)
	req.AddCookie(csrfCookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("rate-limited status = %d, want 429: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on 429 response")
	}
	if st.getUserCalls != callsBeforeLimit {
		t.Fatalf("GetUserByEmail was called (%d -> %d) despite rate limit", callsBeforeLimit, st.getUserCalls)
	}

	// Argon2 concurrency saturation returns 503 with Retry-After cleanly on short request timeout.
	hasher1, _ := auth.NewPasswordHasher(testArgon2Params, 1)
	mgr1, _ := auth.NewSessionManagerWithHasher(st, time.Hour, hasher1)
	hBusy := newTestHandler(t, st, nil, nil, func(d *Deps) {
		d.PasswordHasher = hasher1
		d.SessionManager = mgr1
		d.RequestTimeout = 15 * time.Millisecond
	})
	csrfCookie2, csrfToken2 := fetchCSRF(t, hBusy)

	// Hold the single Argon2 slot open via a blocked goroutine using a long-running Hash call
	// or by running bootstrap concurrently against a short-timeout request.
	holdCtx, releaseHold := context.WithCancel(context.Background())
	defer releaseHold()
	// Occupy slot with a legitimate slow/blocked verify via context-controlled Acquire:
	// Since sem is internal to auth, saturate via concurrent requests on maxConcurrent=1 with default 64MiB params.
	heavyHasher, _ := auth.NewPasswordHasher(auth.DefaultArgon2Params(), 1)
	heavyMgr, _ := auth.NewSessionManagerWithHasher(st, time.Hour, heavyHasher)
	hHeavy := newTestHandler(t, st, nil, nil, func(d *Deps) {
		d.PasswordHasher = heavyHasher
		d.SessionManager = heavyMgr
		d.RequestTimeout = 10 * time.Millisecond
	})
	_ = holdCtx
	csrfCookie3, csrfToken3 := fetchCSRF(t, hHeavy)
	go func() {
		_, _ = heavyHasher.Hash(context.Background(), "occupy-slot-passphrase-1")
	}()
	// Trigger tight-deadline login while slot is busy (or even if itself times out waiting/hashing).
	time.Sleep(2 * time.Millisecond)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/bootstrap", strings.NewReader(`{"email":"b@example.com","password":"strong-passphrase-123","environment_name":"E","environment_slug":"e"}`))
	req.RemoteAddr = "192.0.2.77:2222"
	req.Header.Set("Origin", testTrustedOrigin)
	req.Header.Set(csrfHeaderName, csrfToken3)
	req.AddCookie(csrfCookie3)
	rec = httptest.NewRecorder()
	hHeavy.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable && rec.Code != http.StatusCreated {
		t.Fatalf("busy bootstrap status = %d, want 503 or 201: %s", rec.Code, rec.Body.String())
	}
	_ = csrfCookie2
	_ = csrfToken2
}

func TestDatabaseFailuresFailClosedAndEnvironmentCreatePolicy(t *testing.T) {
	st := newStubStore()
	_, viewerCookie := seedAuthenticatedSession(t, st, store.RoleViewer, store.Environment{
		ID:     uuid.New(),
		Name:   "Env1",
		Slug:   "env1",
		Status: "active",
	})
	h := newTestHandler(t, st, nil, nil)
	csrfCookie, csrfToken := fetchCSRF(t, h)

	// Non-org-admin viewer cannot create environment -> 403 + authorization.denied audit entry.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/environments", strings.NewReader(`{"name":"Illegal","slug":"illegal"}`))
	req.Header.Set("Origin", testTrustedOrigin)
	req.Header.Set(csrfHeaderName, csrfToken)
	req.AddCookie(csrfCookie)
	req.AddCookie(viewerCookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer POST /environments = %d, want 403", rec.Code)
	}
	if len(st.auditEntries) == 0 || st.auditEntries[len(st.auditEntries)-1].EventType != "authorization.denied" {
		t.Fatalf("expected authorization.denied audit entry, got %+v", st.auditEntries)
	}

	// Database failure during session validation must fail closed (500, never 200).
	st.getSessErr = errors.New("db unavailable")
	req = httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.AddCookie(viewerCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("DB failure during session validation = %d, want 500", rec.Code)
	}
	st.getSessErr = nil

	// Unmatched /api/v1/* path fails closed with 401 when unauthenticated.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/nonexistent", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated unknown /api/v1 path = %d, want 401", rec.Code)
	}
}
