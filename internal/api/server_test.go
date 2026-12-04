package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/unknownmember4u/aegis/internal/audit"
	"github.com/unknownmember4u/aegis/internal/store"
)

type stubStore struct {
	pingErr      error
	envs         []store.Environment
	createEnvErr error
	getEnvErr    error
	auditEntries []store.AuditEntry
	listAuditErr error
}

func (s *stubStore) Ping(ctx context.Context) error {
	return s.pingErr
}

func (s *stubStore) ListEnvironments(ctx context.Context, limit, offset int) ([]store.Environment, int, error) {
	return s.envs, len(s.envs), nil
}

func (s *stubStore) CreateEnvironment(ctx context.Context, input store.CreateEnvironmentInput) (store.Environment, error) {
	if s.createEnvErr != nil {
		return store.Environment{}, s.createEnvErr
	}
	now := time.Now().UTC()
	return store.Environment{
		ID:        uuid.New(),
		Name:      input.Name,
		Slug:      input.Slug,
		Status:    "active",
		CreatedAt: now,
		UpdatedAt: now,
	}, nil
}

func (s *stubStore) GetEnvironment(ctx context.Context, id uuid.UUID) (store.Environment, error) {
	if s.getEnvErr != nil {
		return store.Environment{}, s.getEnvErr
	}
	for _, e := range s.envs {
		if e.ID == id {
			return e, nil
		}
	}
	return store.Environment{}, store.ErrNotFound
}

func (s *stubStore) ListAuditEntries(ctx context.Context, filter store.AuditFilter) ([]store.AuditEntry, int, error) {
	if s.listAuditErr != nil {
		return nil, 0, s.listAuditErr
	}
	return s.auditEntries, len(s.auditEntries), nil
}

func TestHealthAndVersionEndpoints(t *testing.T) {
	h := NewHandler(Deps{
		Store:   &stubStore{},
		Version: "0.1.0-test",
		Env:     "test",
	})

	req := httptest.NewRequest(http.MethodGet, "/health/live", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /health/live status = %d, want 200", rec.Code)
	}
	if rec.Header().Get("X-Request-Id") == "" {
		t.Fatal("expected X-Request-Id response header")
	}

	req = httptest.NewRequest(http.MethodGet, "/health/ready", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /health/ready status = %d, want 200", rec.Code)
	}

	unhealthy := NewHandler(Deps{
		Store: &stubStore{pingErr: errors.New("connection refused")},
	})
	req = httptest.NewRequest(http.MethodGet, "/health/ready", nil)
	rec = httptest.NewRecorder()
	unhealthy.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /health/ready when DB down = %d, want 503", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/version", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/version = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "0.1.0-test") {
		t.Fatalf("unexpected version body: %s", rec.Body.String())
	}
}

func TestEnvironmentAndAuditHandlers(t *testing.T) {
	envID := uuid.New()
	st := &stubStore{
		envs: []store.Environment{
			{ID: envID, Name: "Dev", Slug: "dev", Status: "active"},
		},
	}

	h := NewHandler(Deps{
		Store: st,
		AuditVerifier: AuditVerifierFunc(func(ctx context.Context) (audit.Report, error) {
			return audit.Report{
				Valid:            true,
				TotalEntries:     2,
				ValidHashes:      2,
				GenesisCount:     1,
				LinkedEntryCount: 2,
				ChainHeadPresent: true,
				ChainHeadValid:   true,
				Findings:         []audit.Finding{},
			}, nil
		}),
		Logger: slog.New(slog.NewJSONHandler(io.Discard, nil)),
	})

	t.Run("create environment valid", func(t *testing.T) {
		body := strings.NewReader(`{"name":"Staging","slug":"staging"}`)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/environments", body)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("status = %d, want 201: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("create environment rejects unknown field", func(t *testing.T) {
		body := strings.NewReader(`{"name":"Staging","slug":"staging","extra":1}`)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/environments", body)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
	})

	t.Run("create environment conflict maps to 409", func(t *testing.T) {
		st.createEnvErr = store.ErrConflict
		defer func() { st.createEnvErr = nil }()
		body := strings.NewReader(`{"name":"Staging","slug":"staging"}`)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/environments", body)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusConflict {
			t.Fatalf("status = %d, want 409", rec.Code)
		}
	})

	t.Run("get environment invalid uuid returns 400", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/environments/not-a-uuid", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
	})

	t.Run("get environment missing returns 404", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/environments/"+uuid.NewString(), nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("status = %d, want 404", rec.Code)
		}
	})

	t.Run("audit verify returns report", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/audit/verify", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		var rep audit.Report
		if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
			t.Fatalf("unmarshal report: %v", err)
		}
		if !rep.Valid || rep.TotalEntries != 2 {
			t.Fatalf("unexpected report: %+v", rep)
		}
	})
}

func TestPanicRecoveryAndBodyLimit(t *testing.T) {
	var logBuf bytes.Buffer
	h := NewHandler(Deps{
		Store:        &stubStore{},
		Logger:       slog.New(slog.NewJSONHandler(&logBuf, nil)),
		MaxBodyBytes: 32,
		AuditVerifier: AuditVerifierFunc(func(ctx context.Context) (audit.Report, error) {
			panic("simulated verifier panic")
		}),
	})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/audit/verify", nil)
	req.Header.Set("Authorization", "Bearer top-secret-token")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("panic status = %d, want 500", rec.Code)
	}
	if strings.Contains(logBuf.String(), "top-secret-token") {
		t.Fatal("access log leaked Authorization header")
	}

	oversized := strings.Repeat("a", 64)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/environments", strings.NewReader(`{"name":"`+oversized+`","slug":"a"}`))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized status = %d, want 413", rec.Code)
	}
}
