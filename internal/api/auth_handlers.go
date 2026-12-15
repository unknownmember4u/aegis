package api

import (
	"context"
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/unknownmember4u/aegis/internal/auth"
	"github.com/unknownmember4u/aegis/internal/store"
)

const principalContextKey ctxKey = "auth_principal"

// PrincipalFromContext returns the authenticated auth.Principal attached by requireAuthMiddleware.
func PrincipalFromContext(ctx context.Context) (auth.Principal, bool) {
	p, ok := ctx.Value(principalContextKey).(auth.Principal)
	return p, ok
}

func withPrincipal(ctx context.Context, principal auth.Principal) context.Context {
	return context.WithValue(ctx, principalContextKey, principal)
}

func (s *server) requireAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.sessionManager == nil {
			s.writeError(w, r, http.StatusServiceUnavailable, "auth_unavailable", "authentication service is not configured")
			return
		}

		rawToken, ok := extractSessionCookie(r)
		if !ok {
			s.writeError(w, r, http.StatusUnauthorized, "unauthenticated", "authentication required")
			return
		}

		principal, err := s.sessionManager.ValidateSession(r.Context(), rawToken)
		if err != nil {
			if errors.Is(err, auth.ErrUnauthenticated) {
				s.writeError(w, r, http.StatusUnauthorized, "unauthenticated", "authentication required")
				return
			}
			s.logger.Error("session validation failed", "request_id", RequestIDFromContext(r.Context()), "error", err.Error())
			s.writeError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}

		if principal.Session.LastSeenAt == nil || time.Since(*principal.Session.LastSeenAt) > time.Minute {
			if touchErr := s.sessionManager.TouchSession(r.Context(), principal.Session.ID); touchErr != nil {
				s.logger.Error("session touch failed", "request_id", RequestIDFromContext(r.Context()), "error", touchErr.Error())
				s.writeError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
				return
			}
		}

		next.ServeHTTP(w, r.WithContext(withPrincipal(r.Context(), principal)))
	})
}

type bootstrapRequestBody struct {
	Email           string `json:"email"`
	Password        string `json:"password"`
	EnvironmentName string `json:"environment_name"`
	EnvironmentSlug string `json:"environment_slug"`
}

func (s *server) handleBootstrap(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	if s.authStore == nil || s.passwordHasher == nil || s.rateLimiter == nil {
		s.writeError(w, r, http.StatusServiceUnavailable, "auth_unavailable", "authentication service is not configured")
		return
	}

	if dec := s.rateLimiter.AllowIP(r.RemoteAddr); !dec.Allowed {
		s.writeRateLimited(w, r, dec.RetryAfter)
		return
	}

	hasUsers, err := s.authStore.HasUsers(r.Context())
	if err != nil {
		s.logger.Error("bootstrap user check failed", "request_id", RequestIDFromContext(r.Context()), "error", err.Error())
		s.writeError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if hasUsers {
		s.writeError(w, r, http.StatusConflict, "bootstrap_completed", "initial administrator bootstrap has already been completed")
		return
	}

	var body bootstrapRequestBody
	if !s.decodeJSONBody(w, r, &body) {
		return
	}

	envName := strings.TrimSpace(body.EnvironmentName)
	envSlug := strings.TrimSpace(body.EnvironmentSlug)
	if envName == "" || len(envName) > 120 {
		s.writeError(w, r, http.StatusBadRequest, "invalid_input", "environment_name must be between 1 and 120 characters")
		return
	}
	if !slugPattern.MatchString(envSlug) {
		s.writeError(w, r, http.StatusBadRequest, "invalid_input", "environment_slug must match ^[a-z0-9][a-z0-9-]{0,63}$")
		return
	}

	if err := auth.ValidatePasswordInput(body.Password); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "invalid_input", err.Error())
		return
	}

	passwordHash, err := s.passwordHasher.Hash(r.Context(), body.Password)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrAuthBusy):
			w.Header().Set("Retry-After", "2")
			s.writeError(w, r, http.StatusServiceUnavailable, "auth_busy", "authentication service is temporarily busy")
		case errors.Is(err, auth.ErrPasswordInvalid):
			s.writeError(w, r, http.StatusBadRequest, "invalid_input", err.Error())
		default:
			s.logger.Error("bootstrap password hash failed", "request_id", RequestIDFromContext(r.Context()), "error", err.Error())
			s.writeError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
		}
		return
	}

	result, err := s.authStore.BootstrapAdmin(r.Context(), store.BootstrapAdminInput{
		Email:           body.Email,
		PasswordHash:    passwordHash,
		EnvironmentName: envName,
		EnvironmentSlug: envSlug,
		CorrelationID:   correlationUUID(r.Context()),
	})
	if err != nil {
		if errors.Is(err, store.ErrBootstrapCompleted) {
			s.writeError(w, r, http.StatusConflict, "bootstrap_completed", "initial administrator bootstrap has already been completed")
			return
		}
		s.handleStoreError(w, r, "bootstrap admin", err)
		return
	}

	writeJSON(w, http.StatusCreated, result)
}

type loginRequestBody struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

func (s *server) handleLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	if s.sessionManager == nil || s.rateLimiter == nil {
		s.writeError(w, r, http.StatusServiceUnavailable, "auth_unavailable", "authentication service is not configured")
		return
	}

	var body loginRequestBody
	if !s.decodeJSONBody(w, r, &body) {
		return
	}

	normalizedEmail := strings.ToLower(strings.TrimSpace(body.Email))
	if dec := s.rateLimiter.Allow(r.RemoteAddr, normalizedEmail); !dec.Allowed {
		s.writeRateLimited(w, r, dec.RetryAfter)
		return
	}

	if normalizedEmail == "" || body.Password == "" {
		s.writeError(w, r, http.StatusBadRequest, "invalid_input", "email and password are required")
		return
	}

	user, err := s.sessionManager.AuthenticateCredentials(r.Context(), normalizedEmail, body.Password, correlationUUID(r.Context()))
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrInvalidCredentials):
			s.writeError(w, r, http.StatusUnauthorized, "invalid_credentials", "invalid email or password")
		case errors.Is(err, auth.ErrAuthBusy):
			w.Header().Set("Retry-After", "2")
			s.writeError(w, r, http.StatusServiceUnavailable, "auth_busy", "authentication service is temporarily busy")
		default:
			s.logger.Error("login authentication failed", "request_id", RequestIDFromContext(r.Context()), "error", err.Error())
			s.writeError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
		}
		return
	}

	issued, err := s.sessionManager.CreateSession(r.Context(), user, correlationUUID(r.Context()))
	if err != nil {
		s.logger.Error("session creation failed", "request_id", RequestIDFromContext(r.Context()), "error", err.Error())
		s.writeError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	s.setSessionCookie(w, issued.Token.Raw(), issued.Principal.Session.ExpiresAt)
	writeJSON(w, http.StatusOK, issued.Principal)
}

func (s *server) handleLogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	if s.sessionManager == nil {
		s.writeError(w, r, http.StatusServiceUnavailable, "auth_unavailable", "authentication service is not configured")
		return
	}

	rawToken, ok := extractSessionCookie(r)
	if !ok {
		s.writeError(w, r, http.StatusUnauthorized, "unauthenticated", "authentication required")
		return
	}

	if _, err := s.sessionManager.RevokeSessionByToken(r.Context(), rawToken, correlationUUID(r.Context())); err != nil {
		if errors.Is(err, auth.ErrUnauthenticated) {
			s.clearSessionCookie(w)
			s.writeError(w, r, http.StatusUnauthorized, "unauthenticated", "authentication required")
			return
		}
		s.logger.Error("logout revocation failed", "request_id", RequestIDFromContext(r.Context()), "error", err.Error())
		s.writeError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	s.clearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "logged_out",
	})
}

type meResponse struct {
	User        store.User                           `json:"user"`
	Session     store.Session                        `json:"session"`
	Memberships []store.EnvironmentMembershipWithEnv `json:"memberships"`
}

func (s *server) handleMe(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	principal, ok := PrincipalFromContext(r.Context())
	if !ok || s.rbacStore == nil {
		s.writeError(w, r, http.StatusUnauthorized, "unauthenticated", "authentication required")
		return
	}

	memberships, err := s.rbacStore.ListUserMemberships(r.Context(), principal.User.ID)
	if err != nil {
		s.handleStoreError(w, r, "list user memberships", err)
		return
	}

	writeJSON(w, http.StatusOK, meResponse{
		User:        principal.User,
		Session:     principal.Session,
		Memberships: memberships,
	})
}

func (s *server) writeRateLimited(w http.ResponseWriter, r *http.Request, retryAfter time.Duration) {
	secs := int(math.Ceil(retryAfter.Seconds()))
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	s.writeError(w, r, http.StatusTooManyRequests, "rate_limited", "too many authentication attempts; please try again later")
}

func (s *server) decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, s.maxBodyBytes)
	if err := decodeStrictJSON(r.Body, dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			s.writeError(w, r, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds maximum allowed size")
			return false
		}
		s.writeError(w, r, http.StatusBadRequest, "invalid_json", err.Error())
		return false
	}
	return true
}

func (s *server) recordAuthzDenied(ctx context.Context, userID uuid.UUID, envID *uuid.UUID, targetType, targetID, route, permission string) error {
	if s.authStore == nil {
		return errors.New("audit store is not configured")
	}
	// Only attach environment_id when it references a persisted environment to preserve FK validity.
	var validEnvID *uuid.UUID
	if envID != nil {
		if s.store == nil {
			return errors.New("store is not configured")
		}
		if _, err := s.store.GetEnvironment(ctx, *envID); err == nil {
			id := *envID
			validEnvID = &id
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
	}
	var tt, tid *string
	if targetType != "" {
		tt = &targetType
	}
	if targetID != "" {
		tid = &targetID
	}
	if _, err := s.authStore.AppendAuditEntry(ctx, store.AuditEntryInput{
		EnvironmentID: validEnvID,
		ActorUserID:   &userID,
		EventType:     "authorization.denied",
		TargetType:    tt,
		TargetID:      tid,
		Outcome:       store.AuditOutcomeDenied,
		CorrelationID: correlationUUID(ctx),
		Details: map[string]any{
			"route":      route,
			"permission": permission,
		},
	}); err != nil {
		return err
	}
	return nil
}

func (s *server) denyWithAudit(w http.ResponseWriter, r *http.Request, userID uuid.UUID, envID *uuid.UUID, targetType, targetID, route, permission, message string) {
	if err := s.recordAuthzDenied(r.Context(), userID, envID, targetType, targetID, route, permission); err != nil {
		s.logger.Error("mandatory authorization.denied audit recording failed", "request_id", RequestIDFromContext(r.Context()), "error", err.Error())
		s.writeError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	s.writeError(w, r, http.StatusForbidden, "forbidden", message)
}

func correlationUUID(ctx context.Context) *uuid.UUID {
	if parsed, err := uuid.Parse(RequestIDFromContext(ctx)); err == nil {
		return &parsed
	}
	return nil
}
