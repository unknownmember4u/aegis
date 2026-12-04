package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/unknownmember4u/aegis/internal/audit"
	"github.com/unknownmember4u/aegis/internal/store"
)

const (
	defaultLimit      = 50
	maxLimit          = 100
	defaultBodyLimit  = 1 << 20 // 1 MiB
	defaultReqTimeout = 15 * time.Second
	requestIDHeader   = "X-Request-Id"
	maxRequestIDLen   = 64
	devAuthModeHeader = "X-AEGIS-Dev-Mode"
	devAuthModeBanner = "unauthenticated-p0-development-only"
)

var (
	slugPattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

type ctxKey string

const requestIDContextKey ctxKey = "request_id"

// AuditVerifier verifies the integrity of the audit hash chain.
type AuditVerifier interface {
	VerifyChain(ctx context.Context) (audit.Report, error)
}

// AuditVerifierFunc adapts a function to AuditVerifier.
type AuditVerifierFunc func(ctx context.Context) (audit.Report, error)

// VerifyChain executes the underlying verifier function.
func (f AuditVerifierFunc) VerifyChain(ctx context.Context) (audit.Report, error) {
	return f(ctx)
}

// Deps holds dependencies required by the HTTP API router.
type Deps struct {
	Store          store.Store
	AuditVerifier  AuditVerifier
	Logger         *slog.Logger
	Version        string
	Env            string
	RequestTimeout time.Duration
	MaxBodyBytes   int64
}

type server struct {
	store          store.Store
	auditVerifier  AuditVerifier
	logger         *slog.Logger
	version        string
	env            string
	requestTimeout time.Duration
	maxBodyBytes   int64
}

type errorEnvelope struct {
	Error     errorBody `json:"error"`
	RequestID string    `json:"request_id"`
}

type errorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type listResponse[T any] struct {
	Items  []T `json:"items"`
	Total  int `json:"total"`
	Limit  int `json:"limit"`
	Offset int `json:"offset"`
}

// NewHandler constructs the HTTP handler with middleware and P0 REST routes.
func NewHandler(deps Deps) http.Handler {
	logger := deps.Logger
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	reqTimeout := deps.RequestTimeout
	if reqTimeout <= 0 {
		reqTimeout = defaultReqTimeout
	}
	maxBody := deps.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = defaultBodyLimit
	}

	s := &server{
		store:          deps.Store,
		auditVerifier:  deps.AuditVerifier,
		logger:         logger,
		version:        deps.Version,
		env:            deps.Env,
		requestTimeout: reqTimeout,
		maxBodyBytes:   maxBody,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health/live", s.handleLive)
	mux.HandleFunc("GET /health/ready", s.handleReady)
	mux.HandleFunc("GET /api/v1/version", s.handleVersion)
	mux.HandleFunc("GET /api/v1/environments", s.handleListEnvironments)
	mux.HandleFunc("POST /api/v1/environments", s.handleCreateEnvironment)
	mux.HandleFunc("GET /api/v1/environments/{environment_id}", s.handleGetEnvironment)
	mux.HandleFunc("GET /api/v1/audit", s.handleListAuditEntries)
	mux.HandleFunc("GET /api/v1/audit/verify", s.handleVerifyAudit)

	var handler http.Handler = mux
	handler = s.timeoutMiddleware(handler)
	handler = s.panicRecoveryMiddleware(handler)
	handler = s.accessLogMiddleware(handler)
	handler = requestIDMiddleware(handler)
	return handler
}

func (s *server) handleLive(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "alive",
	})
}

func (s *server) handleReady(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"status":   "not_ready",
			"database": "down",
			"error":    "store is not configured",
		})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	if err := s.store.Ping(ctx); err != nil {
		s.logger.Warn("readiness check failed", "request_id", RequestIDFromContext(r.Context()), "error", err.Error())
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"status":   "not_ready",
			"database": "down",
			"error":    "database unreachable",
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"status":   "ready",
		"database": "up",
	})
}

func (s *server) handleVersion(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(devAuthModeHeader, devAuthModeBanner)
	writeJSON(w, http.StatusOK, map[string]string{
		"version":    s.version,
		"env":        s.env,
		"go_version": runtime.Version(),
	})
}

func (s *server) handleListEnvironments(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(devAuthModeHeader, devAuthModeBanner)
	limit, offset, err := parsePagination(r)
	if err != nil {
		s.writeError(w, r, http.StatusBadRequest, "invalid_pagination", err.Error())
		return
	}

	items, total, err := s.store.ListEnvironments(r.Context(), limit, offset)
	if err != nil {
		s.handleStoreError(w, r, "list environments", err)
		return
	}

	writeJSON(w, http.StatusOK, listResponse[store.Environment]{
		Items:  items,
		Total:  total,
		Limit:  limit,
		Offset: offset,
	})
}

type createEnvironmentBody struct {
	Name string `json:"name"`
	Slug string `json:"slug"`
}

func (s *server) handleCreateEnvironment(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(devAuthModeHeader, devAuthModeBanner)
	r.Body = http.MaxBytesReader(w, r.Body, s.maxBodyBytes)

	var body createEnvironmentBody
	if err := decodeStrictJSON(r.Body, &body); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			s.writeError(w, r, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds maximum allowed size")
			return
		}
		s.writeError(w, r, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	name := strings.TrimSpace(body.Name)
	slug := strings.TrimSpace(body.Slug)
	if name == "" || len(name) > 120 {
		s.writeError(w, r, http.StatusBadRequest, "invalid_input", "name must be between 1 and 120 characters")
		return
	}
	if !slugPattern.MatchString(slug) {
		s.writeError(w, r, http.StatusBadRequest, "invalid_input", "slug must match ^[a-z0-9][a-z0-9-]{0,63}$")
		return
	}

	var corrID *uuid.UUID
	if parsed, err := uuid.Parse(RequestIDFromContext(r.Context())); err == nil {
		corrID = &parsed
	}

	env, err := s.store.CreateEnvironment(r.Context(), store.CreateEnvironmentInput{
		Name:          name,
		Slug:          slug,
		CorrelationID: corrID,
	})
	if err != nil {
		s.handleStoreError(w, r, "create environment", err)
		return
	}

	writeJSON(w, http.StatusCreated, env)
}

func (s *server) handleGetEnvironment(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(devAuthModeHeader, devAuthModeBanner)
	rawID := r.PathValue("environment_id")
	id, err := uuid.Parse(rawID)
	if err != nil {
		s.writeError(w, r, http.StatusBadRequest, "invalid_uuid", "environment_id must be a valid UUID")
		return
	}

	env, err := s.store.GetEnvironment(r.Context(), id)
	if err != nil {
		s.handleStoreError(w, r, "get environment", err)
		return
	}

	writeJSON(w, http.StatusOK, env)
}

func (s *server) handleListAuditEntries(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(devAuthModeHeader, devAuthModeBanner)
	limit, offset, err := parsePagination(r)
	if err != nil {
		s.writeError(w, r, http.StatusBadRequest, "invalid_pagination", err.Error())
		return
	}

	filter := store.AuditFilter{
		Limit:     limit,
		Offset:    offset,
		EventType: strings.TrimSpace(r.URL.Query().Get("event_type")),
		Outcome:   strings.TrimSpace(r.URL.Query().Get("outcome")),
	}

	if rawEnvID := strings.TrimSpace(r.URL.Query().Get("environment_id")); rawEnvID != "" {
		parsed, err := uuid.Parse(rawEnvID)
		if err != nil {
			s.writeError(w, r, http.StatusBadRequest, "invalid_uuid", "environment_id query parameter must be a valid UUID")
			return
		}
		filter.EnvironmentID = &parsed
	}

	if filter.Outcome != "" && !isValidOutcome(filter.Outcome) {
		s.writeError(w, r, http.StatusBadRequest, "invalid_input", "outcome must be one of success, failure, denied, pending")
		return
	}

	items, total, err := s.store.ListAuditEntries(r.Context(), filter)
	if err != nil {
		s.handleStoreError(w, r, "list audit entries", err)
		return
	}

	writeJSON(w, http.StatusOK, listResponse[store.AuditEntry]{
		Items:  items,
		Total:  total,
		Limit:  limit,
		Offset: offset,
	})
}

func (s *server) handleVerifyAudit(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(devAuthModeHeader, devAuthModeBanner)
	if s.auditVerifier == nil {
		s.writeError(w, r, http.StatusInternalServerError, "verifier_unavailable", "audit verifier is not configured")
		return
	}

	report, err := s.auditVerifier.VerifyChain(r.Context())
	if err != nil {
		s.logger.Error("audit verification failed", "request_id", RequestIDFromContext(r.Context()), "error", err.Error())
		s.writeError(w, r, http.StatusInternalServerError, "verification_error", "failed to verify audit chain")
		return
	}

	writeJSON(w, http.StatusOK, report)
}

func (s *server) handleStoreError(w http.ResponseWriter, r *http.Request, op string, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.writeError(w, r, http.StatusNotFound, "not_found", "requested resource was not found")
	case errors.Is(err, store.ErrConflict):
		s.writeError(w, r, http.StatusConflict, "conflict", "resource already exists")
	case errors.Is(err, store.ErrInvalidInput):
		s.writeError(w, r, http.StatusBadRequest, "invalid_input", err.Error())
	default:
		s.logger.Error(op+" failed", "request_id", RequestIDFromContext(r.Context()), "error", err.Error())
		s.writeError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

func (s *server) writeError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	writeJSON(w, status, errorEnvelope{
		Error: errorBody{
			Code:    code,
			Message: message,
		},
		RequestID: RequestIDFromContext(r.Context()),
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func decodeStrictJSON(r io.Reader, dst any) error {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON payload: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("request body must contain a single JSON object")
	}
	return nil
}

func parsePagination(r *http.Request) (int, int, error) {
	limit := defaultLimit
	offset := 0

	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > maxLimit {
			return 0, 0, fmt.Errorf("limit must be an integer between 1 and %d", maxLimit)
		}
		limit = v
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("offset")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 {
			return 0, 0, errors.New("offset must be a non-negative integer")
		}
		offset = v
	}
	return limit, offset, nil
}

func isValidOutcome(outcome string) bool {
	switch outcome {
	case "success", "failure", "denied", "pending":
		return true
	default:
		return false
	}
}

// RequestIDFromContext returns the correlation/request ID bound to ctx.
func RequestIDFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(requestIDContextKey).(string); ok {
		return v
	}
	return ""
}

func requestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := strings.TrimSpace(r.Header.Get(requestIDHeader))
		if len(reqID) > maxRequestIDLen || !requestIDPattern.MatchString(reqID) {
			reqID = uuid.NewString()
		}
		w.Header().Set(requestIDHeader, reqID)
		ctx := context.WithValue(r.Context(), requestIDContextKey, reqID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *server) timeoutMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), s.requestTimeout)
		defer cancel()
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *server) panicRecoveryMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				s.logger.Error("recovered from HTTP handler panic",
					"request_id", RequestIDFromContext(r.Context()),
					"method", r.Method,
					"path", r.URL.Path,
					"panic", fmt.Sprintf("%v", rec),
				)
				s.writeError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Write(p []byte) (int, error) {
	if sr.status == 0 {
		sr.status = http.StatusOK
	}
	n, err := sr.ResponseWriter.Write(p)
	sr.bytes += n
	return n, err
}

func (s *server) accessLogMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		s.logger.Info("http request",
			"request_id", RequestIDFromContext(r.Context()),
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"bytes", rec.bytes,
			"duration_ms", time.Since(start).Milliseconds(),
		)
	})
}
