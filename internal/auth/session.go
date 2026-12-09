package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/unknownmember4u/aegis/internal/store"
)

const (
	// DefaultSessionTTL is the default lifetime for newly issued user sessions.
	DefaultSessionTTL = 12 * time.Hour
)

var (
	// ErrUnauthenticated indicates missing, malformed, expired, or revoked authentication state.
	ErrUnauthenticated = errors.New("authentication required or session invalid")
	// ErrInvalidCredentials indicates failed login credentials (uniform to prevent user enumeration).
	ErrInvalidCredentials = errors.New("invalid email or password")
	// ErrSessionExpired indicates a session's expiration timestamp has passed.
	ErrSessionExpired = errors.New("session expired")
	// ErrSessionNotFound indicates a target session ID does not exist or is already revoked.
	ErrSessionNotFound = errors.New("session not found")
)

// Principal represents the authenticated user and active session metadata.
// Neither password hashes nor raw tokens/token hashes are exposed.
type Principal struct {
	User    store.User    `json:"user"`
	Session store.Session `json:"session"`
}

// IssuedSession pairs a newly created Principal with the one-time SessionToken
// needed to set an HttpOnly session cookie.
type IssuedSession struct {
	Principal Principal
	Token     SessionToken
}

// LogValue redacts the raw token while logging user/session identifiers.
func (s IssuedSession) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Any("user", s.Principal.User),
		slog.String("session_id", s.Principal.Session.ID.String()),
		slog.Any("token", s.Token),
	)
}

// String redacts the embedded token.
func (s IssuedSession) String() string {
	return fmt.Sprintf("IssuedSession{user_id:%s session_id:%s token:[REDACTED]}", s.Principal.User.ID, s.Principal.Session.ID)
}

// MarshalJSON refuses to serialize an IssuedSession because it contains a raw SessionToken.
func (s IssuedSession) MarshalJSON() ([]byte, error) {
	return nil, errors.New("issued session with raw token cannot be serialized to JSON")
}

// SessionManager coordinates credential verification, session creation,
// active-session validation, and revocation using store.AuthStore.
type SessionManager struct {
	store  store.AuthStore
	hasher *PasswordHasher
	ttl    time.Duration
	now    func() time.Time
}

// NewSessionManager constructs a SessionManager backed by st with the given session TTL
// and the default bounded PasswordHasher.
func NewSessionManager(st store.AuthStore, ttl time.Duration) (*SessionManager, error) {
	return NewSessionManagerWithHasher(st, ttl, defaultPasswordHasher)
}

// NewSessionManagerWithHasher constructs a SessionManager backed by st, ttl, and hasher.
func NewSessionManagerWithHasher(st store.AuthStore, ttl time.Duration, hasher *PasswordHasher) (*SessionManager, error) {
	if st == nil {
		return nil, errors.New("session manager requires non-nil AuthStore")
	}
	if ttl <= 0 {
		return nil, errors.New("session TTL must be positive")
	}
	if hasher == nil {
		return nil, errors.New("session manager requires non-nil PasswordHasher")
	}
	return &SessionManager{
		store:  st,
		hasher: hasher,
		ttl:    ttl,
		now:    func() time.Time { return time.Now().UTC() },
	}, nil
}

// TTL returns the configured session lifetime.
func (m *SessionManager) TTL() time.Duration {
	if m == nil {
		return 0
	}
	return m.ttl
}

// AuthenticateCredentials verifies email and password with constant-time Argon2id
// checks, running dummy verification for unknown or disabled accounts to prevent
// user enumeration, and recording login failures in the audit log without secrets.
// Persistence errors remain distinguishable from ErrInvalidCredentials.
func (m *SessionManager) AuthenticateCredentials(ctx context.Context, email, password string, correlationID *uuid.UUID) (store.User, error) {
	user, err := m.store.GetUserByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrInvalidInput) {
			// Equalize work when account does not exist or email is malformed.
			if len(password) > 0 && len(password) <= MaxPasswordLength {
				if _, dummyErr := m.hasher.Verify(ctx, password, DummyPasswordHash()); errors.Is(dummyErr, ErrAuthBusy) {
					return store.User{}, dummyErr
				}
			}
			if auditErr := m.recordFailedLogin(ctx, nil, "invalid_credentials", correlationID); auditErr != nil {
				return store.User{}, auditErr
			}
			return store.User{}, ErrInvalidCredentials
		}
		return store.User{}, fmt.Errorf("lookup user for authentication: %w", err)
	}

	ok, verErr := m.hasher.Verify(ctx, password, user.PasswordHash)
	if verErr != nil {
		if errors.Is(verErr, ErrPasswordInvalid) {
			if auditErr := m.recordFailedLogin(ctx, &user.ID, "invalid_credentials", correlationID); auditErr != nil {
				return store.User{}, auditErr
			}
			return store.User{}, ErrInvalidCredentials
		}
		return store.User{}, fmt.Errorf("verify stored password hash: %w", verErr)
	}

	if !ok {
		if auditErr := m.recordFailedLogin(ctx, &user.ID, "invalid_credentials", correlationID); auditErr != nil {
			return store.User{}, auditErr
		}
		return store.User{}, ErrInvalidCredentials
	}

	if user.Status != store.UserStatusActive {
		if auditErr := m.recordFailedLogin(ctx, &user.ID, "account_disabled", correlationID); auditErr != nil {
			return store.User{}, auditErr
		}
		return store.User{}, ErrInvalidCredentials
	}

	user.PasswordHash = ""
	return user, nil
}

func (m *SessionManager) recordFailedLogin(ctx context.Context, actorUserID *uuid.UUID, reason string, correlationID *uuid.UUID) error {
	_, err := m.store.AppendAuditEntry(ctx, store.AuditEntryInput{
		ActorUserID:   actorUserID,
		EventType:     "auth.login.failed",
		Outcome:       store.AuditOutcomeFailure,
		CorrelationID: correlationID,
		Details: map[string]any{
			"reason": reason,
		},
	})
	if err != nil {
		return fmt.Errorf("record failed login audit entry: %w", err)
	}
	return nil
}

// CreateSession issues a cryptographically random session token for an active user
// and persists only its SHA-256 digest atomically with an auth.login.succeeded audit entry.
func (m *SessionManager) CreateSession(ctx context.Context, user store.User, correlationID *uuid.UUID) (IssuedSession, error) {
	if user.ID == uuid.Nil || user.Status != store.UserStatusActive {
		return IssuedSession{}, ErrUnauthenticated
	}

	tok, err := GenerateSessionToken()
	if err != nil {
		return IssuedSession{}, err
	}

	expiresAt := m.now().Add(m.ttl)
	sess, err := m.store.CreateSession(ctx, store.CreateSessionInput{
		UserID:        user.ID,
		TokenHash:     tok.Hash(),
		ExpiresAt:     expiresAt,
		RecordAudit:   true,
		CorrelationID: correlationID,
	})
	if err != nil {
		return IssuedSession{}, fmt.Errorf("persist session: %w", err)
	}

	user.PasswordHash = ""
	return IssuedSession{
		Principal: Principal{
			User:    user,
			Session: sess,
		},
		Token: tok,
	}, nil
}

// ValidateSession validates a raw session token via its SHA-256 hash,
// failing closed on malformed tokens, revoked/expired sessions, and disabled users.
// Persistence errors are returned unwrapped from ErrUnauthenticated.
func (m *SessionManager) ValidateSession(ctx context.Context, rawToken string) (Principal, error) {
	tokenHash, err := HashSessionToken(rawToken)
	if err != nil {
		return Principal{}, fmt.Errorf("%w: %w", ErrUnauthenticated, err)
	}

	authSess, err := m.store.GetActiveSessionByTokenHash(ctx, tokenHash)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return Principal{}, ErrUnauthenticated
		}
		return Principal{}, fmt.Errorf("lookup active session: %w", err)
	}

	if authSess.User.ID == uuid.Nil || authSess.Session.ID == uuid.Nil || authSess.User.Status != store.UserStatusActive || authSess.Session.RevokedAt != nil {
		return Principal{}, ErrUnauthenticated
	}
	if !authSess.Session.ExpiresAt.After(m.now()) {
		return Principal{}, fmt.Errorf("%w: %w", ErrUnauthenticated, ErrSessionExpired)
	}

	authSess.User.PasswordHash = ""
	return Principal{
		User:    authSess.User,
		Session: authSess.Session,
	}, nil
}

// TouchSession updates last_seen_at for an active session.
func (m *SessionManager) TouchSession(ctx context.Context, sessionID uuid.UUID) error {
	return m.store.TouchSession(ctx, sessionID)
}

// RevokeSessionByToken revokes the active session matching rawToken (logout).
func (m *SessionManager) RevokeSessionByToken(ctx context.Context, rawToken string, correlationID *uuid.UUID) (store.Session, error) {
	tokenHash, err := HashSessionToken(rawToken)
	if err != nil {
		return store.Session{}, fmt.Errorf("%w: %w", ErrUnauthenticated, err)
	}

	sess, err := m.store.RevokeSessionByTokenHash(ctx, tokenHash, correlationID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return store.Session{}, ErrUnauthenticated
		}
		return store.Session{}, fmt.Errorf("revoke session: %w", err)
	}
	return sess, nil
}

// RevokeSessionByID revokes a specific session owned by ownerUserID.
func (m *SessionManager) RevokeSessionByID(ctx context.Context, sessionID, ownerUserID uuid.UUID, correlationID *uuid.UUID) error {
	if sessionID == uuid.Nil || ownerUserID == uuid.Nil {
		return ErrSessionNotFound
	}
	err := m.store.RevokeSessionByID(ctx, store.RevokeSessionInput{
		SessionID:     sessionID,
		OwnerUserID:   &ownerUserID,
		ActorUserID:   &ownerUserID,
		EventType:     "session.revoked",
		CorrelationID: correlationID,
	})
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ErrSessionNotFound
		}
		return fmt.Errorf("revoke session by id: %w", err)
	}
	return nil
}
