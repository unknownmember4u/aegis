package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/unknownmember4u/aegis/internal/store"
)

type stubAuthStore struct {
	usersByEmail   map[string]store.User
	sessionsByHash map[[32]byte]store.AuthenticatedSession
	getUserErr     error
	createSessErr  error
	getSessErr     error
	revokeSessErr  error
	auditEntries   []store.AuditEntryInput
}

func newStubAuthStore() *stubAuthStore {
	return &stubAuthStore{
		usersByEmail:   make(map[string]store.User),
		sessionsByHash: make(map[[32]byte]store.AuthenticatedSession),
	}
}

func (s *stubAuthStore) HasUsers(ctx context.Context) (bool, error) {
	return len(s.usersByEmail) > 0, nil
}

func (s *stubAuthStore) BootstrapAdmin(ctx context.Context, input store.BootstrapAdminInput) (store.BootstrapAdminResult, error) {
	return store.BootstrapAdminResult{}, errors.New("not implemented in stub")
}

func (s *stubAuthStore) CreateUser(ctx context.Context, input store.CreateUserInput) (store.User, error) {
	return store.User{}, errors.New("not implemented in stub")
}

func (s *stubAuthStore) GetUserByEmail(ctx context.Context, email string) (store.User, error) {
	if s.getUserErr != nil {
		return store.User{}, s.getUserErr
	}
	u, ok := s.usersByEmail[strings.ToLower(strings.TrimSpace(email))]
	if !ok {
		return store.User{}, store.ErrNotFound
	}
	return u, nil
}

func (s *stubAuthStore) GetUserByID(ctx context.Context, id uuid.UUID) (store.User, error) {
	for _, u := range s.usersByEmail {
		if u.ID == id {
			u.PasswordHash = ""
			return u, nil
		}
	}
	return store.User{}, store.ErrNotFound
}

func (s *stubAuthStore) UpdateUserStatus(ctx context.Context, input store.UpdateUserStatusInput) (store.User, error) {
	return store.User{}, errors.New("not implemented in stub")
}

func (s *stubAuthStore) UpdateUserOrgRole(ctx context.Context, input store.UpdateUserOrgRoleInput) (store.User, error) {
	return store.User{}, errors.New("not implemented in stub")
}

func (s *stubAuthStore) CreateSession(ctx context.Context, input store.CreateSessionInput) (store.Session, error) {
	if s.createSessErr != nil {
		return store.Session{}, s.createSessErr
	}
	var foundUser store.User
	var ok bool
	for _, u := range s.usersByEmail {
		if u.ID == input.UserID {
			foundUser = u
			ok = true
			break
		}
	}
	if !ok {
		return store.Session{}, store.ErrNotFound
	}
	sess := store.Session{
		ID:        uuid.New(),
		UserID:    input.UserID,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: input.ExpiresAt,
	}
	foundUser.PasswordHash = ""
	s.sessionsByHash[input.TokenHash] = store.AuthenticatedSession{
		Session: sess,
		User:    foundUser,
	}
	if input.RecordAudit {
		s.auditEntries = append(s.auditEntries, store.AuditEntryInput{
			ActorUserID: &input.UserID,
			EventType:   "auth.login.succeeded",
			Outcome:     store.AuditOutcomeSuccess,
		})
	}
	return sess, nil
}

func (s *stubAuthStore) GetActiveSessionByTokenHash(ctx context.Context, tokenHash [32]byte) (store.AuthenticatedSession, error) {
	if s.getSessErr != nil {
		return store.AuthenticatedSession{}, s.getSessErr
	}
	as, ok := s.sessionsByHash[tokenHash]
	if !ok {
		return store.AuthenticatedSession{}, store.ErrNotFound
	}
	if as.Session.RevokedAt != nil || as.User.Status != store.UserStatusActive {
		return store.AuthenticatedSession{}, store.ErrNotFound
	}
	return as, nil
}

func (s *stubAuthStore) TouchSession(ctx context.Context, sessionID uuid.UUID) error {
	return nil
}

func (s *stubAuthStore) RevokeSessionByID(ctx context.Context, input store.RevokeSessionInput) error {
	if s.revokeSessErr != nil {
		return s.revokeSessErr
	}
	for k, as := range s.sessionsByHash {
		if as.Session.ID == input.SessionID {
			if input.OwnerUserID != nil && as.Session.UserID != *input.OwnerUserID {
				return store.ErrNotFound
			}
			now := time.Now().UTC()
			as.Session.RevokedAt = &now
			s.sessionsByHash[k] = as
			return nil
		}
	}
	return store.ErrNotFound
}

func (s *stubAuthStore) RevokeSessionByTokenHash(ctx context.Context, tokenHash [32]byte, correlationID *uuid.UUID) (store.Session, error) {
	if s.revokeSessErr != nil {
		return store.Session{}, s.revokeSessErr
	}
	as, ok := s.sessionsByHash[tokenHash]
	if !ok || as.Session.RevokedAt != nil {
		return store.Session{}, store.ErrNotFound
	}
	now := time.Now().UTC()
	as.Session.RevokedAt = &now
	s.sessionsByHash[tokenHash] = as
	return as.Session, nil
}

func (s *stubAuthStore) RevokeAllUserSessions(ctx context.Context, userID uuid.UUID, actorUserID *uuid.UUID, correlationID *uuid.UUID) (int64, error) {
	return 0, nil
}

func (s *stubAuthStore) AppendAuditEntry(ctx context.Context, input store.AuditEntryInput) (store.AuditEntry, error) {
	s.auditEntries = append(s.auditEntries, input)
	return store.AuditEntry{}, nil
}

func TestSessionManagerLifecycleAndErrorDistinction(t *testing.T) {
	if _, err := NewSessionManager(nil, time.Hour); err == nil {
		t.Fatal("expected error for nil store")
	}
	st := newStubAuthStore()
	if _, err := NewSessionManager(st, 0); err == nil {
		t.Fatal("expected error for non-positive TTL")
	}

	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	mgr, err := NewSessionManager(st, time.Hour)
	if err != nil {
		t.Fatalf("NewSessionManager: %v", err)
	}
	mgr.now = func() time.Time { return now }

	const password = "strong-passphrase-for-aegis"
	pwHash, err := HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	activeUser := store.User{
		ID:           uuid.New(),
		Email:        "operator@example.com",
		PasswordHash: pwHash,
		Status:       store.UserStatusActive,
	}
	disabledUser := store.User{
		ID:           uuid.New(),
		Email:        "disabled@example.com",
		PasswordHash: pwHash,
		Status:       store.UserStatusDisabled,
	}
	st.usersByEmail[activeUser.Email] = activeUser
	st.usersByEmail[disabledUser.Email] = disabledUser

	ctx := context.Background()

	// 1. Valid login + session issuance.
	authed, err := mgr.AuthenticateCredentials(ctx, "OPERATOR@example.com", password, nil)
	if err != nil {
		t.Fatalf("AuthenticateCredentials valid: %v", err)
	}
	if authed.PasswordHash != "" {
		t.Fatal("AuthenticateCredentials did not strip PasswordHash")
	}

	issued, err := mgr.CreateSession(ctx, authed, nil)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	rawTok := issued.Token.Raw()
	if _, storedRawAsKey := st.sessionsByHash[[32]byte{}]; storedRawAsKey {
		t.Fatal("unexpected zero token hash stored")
	}
	if _, storedHashed := st.sessionsByHash[issued.Token.Hash()]; !storedHashed {
		t.Fatal("expected SHA-256 token hash to be stored")
	}

	// Principal JSON never contains raw token, hash, or password hash.
	principalJSON, err := json.Marshal(issued.Principal)
	if err != nil {
		t.Fatalf("json.Marshal(Principal): %v", err)
	}
	if strings.Contains(string(principalJSON), rawTok) || strings.Contains(string(principalJSON), pwHash) || strings.Contains(string(principalJSON), "token_hash") {
		t.Fatalf("Principal JSON leaked sensitive field: %s", string(principalJSON))
	}

	// 2. Active session validation succeeds.
	principal, err := mgr.ValidateSession(ctx, rawTok)
	if err != nil {
		t.Fatalf("ValidateSession valid: %v", err)
	}
	if principal.User.ID != activeUser.ID || principal.Session.ID != issued.Principal.Session.ID {
		t.Fatalf("unexpected Principal: %+v", principal)
	}

	// 3. Uniform login failure for wrong password, unknown email, and disabled user.
	for _, tc := range []struct {
		name  string
		email string
		pw    string
	}{
		{"wrong_password", activeUser.Email, "wrong-password-123"},
		{"unknown_email", "nobody@example.com", password},
		{"disabled_user", disabledUser.Email, password},
	} {
		t.Run("login_"+tc.name, func(t *testing.T) {
			_, err := mgr.AuthenticateCredentials(ctx, tc.email, tc.pw, nil)
			if !errors.Is(err, ErrInvalidCredentials) {
				t.Fatalf("error = %v, want ErrInvalidCredentials", err)
			}
		})
	}

	// 4. Malformed token rejected cleanly.
	if _, err := mgr.ValidateSession(ctx, "not-a-valid-token"); !errors.Is(err, ErrUnauthenticated) || !errors.Is(err, ErrTokenMalformed) {
		t.Fatalf("malformed token error = %v, want ErrUnauthenticated + ErrTokenMalformed", err)
	}

	// 5. Expired session fails closed.
	now = now.Add(2 * time.Hour)
	if _, err := mgr.ValidateSession(ctx, rawTok); !errors.Is(err, ErrUnauthenticated) || !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("expired session error = %v, want ErrUnauthenticated + ErrSessionExpired", err)
	}
	now = now.Add(-2 * time.Hour)

	// 6. Persistence errors stay distinguishable from auth failures.
	dbErr := errors.New("postgres connection dropped")
	st.getUserErr = dbErr
	_, err = mgr.AuthenticateCredentials(ctx, activeUser.Email, password, nil)
	if err == nil || errors.Is(err, ErrInvalidCredentials) || !errors.Is(err, dbErr) {
		t.Fatalf("expected distinguishable persistence error on login, got %v", err)
	}
	st.getUserErr = nil

	st.getSessErr = dbErr
	_, err = mgr.ValidateSession(ctx, rawTok)
	if err == nil || errors.Is(err, ErrUnauthenticated) || !errors.Is(err, dbErr) {
		t.Fatalf("expected distinguishable persistence error on validate, got %v", err)
	}
	st.getSessErr = nil

	// 7. Revocation (logout & by ID).
	if err := mgr.RevokeSessionByID(ctx, issued.Principal.Session.ID, disabledUser.ID, nil); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("cross-owner RevokeSessionByID error = %v, want ErrSessionNotFound", err)
	}
	if _, err := mgr.RevokeSessionByToken(ctx, rawTok, nil); err != nil {
		t.Fatalf("RevokeSessionByToken: %v", err)
	}
	if _, err := mgr.ValidateSession(ctx, rawTok); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("post-logout ValidateSession error = %v, want ErrUnauthenticated", err)
	}
	if _, err := mgr.RevokeSessionByToken(ctx, rawTok, nil); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("double logout error = %v, want ErrUnauthenticated", err)
	}

	// Disabled user cannot create session.
	if _, err := mgr.CreateSession(ctx, disabledUser, nil); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("CreateSession disabled user error = %v, want ErrUnauthenticated", err)
	}

	// IssuedSession never serializes or logs its raw token.
	if _, err := json.Marshal(issued); err == nil {
		t.Fatal("expected json.Marshal(IssuedSession) to fail")
	}
	if strings.Contains(fmt.Sprintf("%v %+v", issued, issued), rawTok) {
		t.Fatal("IssuedSession String() leaked raw token")
	}
	var logBuf bytes.Buffer
	slog.New(slog.NewJSONHandler(&logBuf, nil)).Info("issued", "session", issued)
	if strings.Contains(logBuf.String(), rawTok) {
		t.Fatalf("IssuedSession slog output leaked raw token: %s", logBuf.String())
	}
}
