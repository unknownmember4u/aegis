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
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/unknownmember4u/aegis/internal/audit"
	"github.com/unknownmember4u/aegis/internal/auth"
	"github.com/unknownmember4u/aegis/internal/store"
)

const testTrustedOrigin = "http://127.0.0.1:8080"

var testArgon2Params = auth.Argon2Params{
	Time:      1,
	MemoryKiB: 8 * 1024,
	Threads:   1,
	SaltLen:   16,
	KeyLen:    32,
}

type stubStore struct {
	mu sync.Mutex

	pingErr          error
	hasUsersErr      error
	getUserErr       error
	getSessErr       error
	createEnvErr     error
	getEnvErr        error
	listAuditErr     error
	appendAuditErr   error
	updateOrgRoleErr error
	hasAdminErr      error
	hasAnyErr        error

	usersByID      map[uuid.UUID]store.User
	usersByEmail   map[string]store.User
	sessionsByHash map[[32]byte]store.AuthenticatedSession
	envs           []store.Environment
	memberships    map[[2]uuid.UUID]store.EnvironmentMembership
	auditEntries   []store.AuditEntry
	getUserCalls   int
}

func newStubStore() *stubStore {
	return &stubStore{
		usersByID:      make(map[uuid.UUID]store.User),
		usersByEmail:   make(map[string]store.User),
		sessionsByHash: make(map[[32]byte]store.AuthenticatedSession),
		memberships:    make(map[[2]uuid.UUID]store.EnvironmentMembership),
	}
}

func (s *stubStore) Ping(ctx context.Context) error {
	return s.pingErr
}

func (s *stubStore) ListEnvironments(ctx context.Context, limit, offset int) ([]store.Environment, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]store.Environment(nil), s.envs...), len(s.envs), nil
}

func (s *stubStore) CreateEnvironment(ctx context.Context, input store.CreateEnvironmentInput) (store.Environment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.createEnvErr != nil {
		return store.Environment{}, s.createEnvErr
	}
	now := time.Now().UTC()
	env := store.Environment{
		ID:        uuid.New(),
		Name:      input.Name,
		Slug:      input.Slug,
		Status:    "active",
		CreatedAt: now,
		UpdatedAt: now,
	}
	s.envs = append(s.envs, env)
	return env, nil
}

func (s *stubStore) GetEnvironment(ctx context.Context, id uuid.UUID) (store.Environment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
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
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listAuditErr != nil {
		return nil, 0, s.listAuditErr
	}
	return append([]store.AuditEntry(nil), s.auditEntries...), len(s.auditEntries), nil
}

func (s *stubStore) HasUsers(ctx context.Context) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hasUsersErr != nil {
		return false, s.hasUsersErr
	}
	return len(s.usersByID) > 0, nil
}

func (s *stubStore) BootstrapAdmin(ctx context.Context, input store.BootstrapAdminInput) (store.BootstrapAdminResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.usersByID) > 0 {
		return store.BootstrapAdminResult{}, store.ErrBootstrapCompleted
	}
	now := time.Now().UTC()
	u := store.User{
		ID:           uuid.New(),
		Email:        strings.ToLower(strings.TrimSpace(input.Email)),
		PasswordHash: input.PasswordHash,
		Status:       store.UserStatusActive,
		OrgRole:      store.OrgRoleAdmin,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	s.usersByID[u.ID] = u
	s.usersByEmail[u.Email] = u

	res := store.BootstrapAdminResult{User: u}
	res.User.PasswordHash = ""
	if input.EnvironmentName != "" && input.EnvironmentSlug != "" {
		env := store.Environment{
			ID:        uuid.New(),
			Name:      input.EnvironmentName,
			Slug:      input.EnvironmentSlug,
			Status:    "active",
			CreatedAt: now,
			UpdatedAt: now,
		}
		s.envs = append(s.envs, env)
		m := store.EnvironmentMembership{
			UserID:            u.ID,
			EnvironmentID:     env.ID,
			Role:              store.RoleAdmin,
			EnvironmentStatus: "active",
			CreatedAt:         now,
		}
		s.memberships[[2]uuid.UUID{u.ID, env.ID}] = m
		res.Environment = &env
		res.Membership = &m
	}
	return res, nil
}

func (s *stubStore) CreateUser(ctx context.Context, input store.CreateUserInput) (store.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	email := strings.ToLower(strings.TrimSpace(input.Email))
	if _, exists := s.usersByEmail[email]; exists {
		return store.User{}, store.ErrConflict
	}
	now := time.Now().UTC()
	status := input.Status
	if status == "" {
		status = store.UserStatusActive
	}
	u := store.User{
		ID:           uuid.New(),
		Email:        email,
		PasswordHash: input.PasswordHash,
		Status:       status,
		OrgRole:      store.OrgRoleMember,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	s.usersByID[u.ID] = u
	s.usersByEmail[email] = u
	targetType := "user"
	targetID := u.ID.String()
	raw, _ := json.Marshal(map[string]any{"email": u.Email, "org_role": u.OrgRole, "status": u.Status})
	s.auditEntries = append(s.auditEntries, store.AuditEntry{
		ID:            uuid.New(),
		OccurredAt:    now,
		ActorUserID:   input.ActorUserID,
		EventType:     "user.provisioned",
		TargetType:    &targetType,
		TargetID:      &targetID,
		Outcome:       store.AuditOutcomeSuccess,
		CorrelationID: input.CorrelationID,
		Details:       raw,
	})
	return u, nil
}

func (s *stubStore) GetUserByEmail(ctx context.Context, email string) (store.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.getUserCalls++
	if s.getUserErr != nil {
		return store.User{}, s.getUserErr
	}
	u, ok := s.usersByEmail[strings.ToLower(strings.TrimSpace(email))]
	if !ok {
		return store.User{}, store.ErrNotFound
	}
	return u, nil
}

func (s *stubStore) GetUserByID(ctx context.Context, id uuid.UUID) (store.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.usersByID[id]
	if !ok {
		return store.User{}, store.ErrNotFound
	}
	u.PasswordHash = ""
	return u, nil
}

func (s *stubStore) UpdateUserStatus(ctx context.Context, input store.UpdateUserStatusInput) (store.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.usersByID[input.UserID]
	if !ok {
		return store.User{}, store.ErrNotFound
	}
	if u.OrgRole == store.OrgRoleAdmin && u.Status == store.UserStatusActive && input.Status != store.UserStatusActive {
		activeOrgAdmins := 0
		for _, candidate := range s.usersByID {
			if candidate.OrgRole == store.OrgRoleAdmin && candidate.Status == store.UserStatusActive {
				activeOrgAdmins++
			}
		}
		if activeOrgAdmins <= 1 {
			return store.User{}, store.ErrLastOrgAdmin
		}
	}
	u.Status = input.Status
	u.UpdatedAt = time.Now().UTC()
	s.usersByID[u.ID] = u
	s.usersByEmail[u.Email] = u
	return u, nil
}

func (s *stubStore) UpdateUserOrgRole(ctx context.Context, input store.UpdateUserOrgRoleInput) (store.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.updateOrgRoleErr != nil {
		return store.User{}, s.updateOrgRoleErr
	}
	if !store.IsValidOrgRole(input.OrgRole) {
		return store.User{}, store.ErrInvalidInput
	}
	u, ok := s.usersByID[input.UserID]
	if !ok {
		return store.User{}, store.ErrNotFound
	}
	if u.OrgRole == store.OrgRoleAdmin && u.Status == store.UserStatusActive && input.OrgRole != store.OrgRoleAdmin {
		activeOrgAdmins := 0
		for _, candidate := range s.usersByID {
			if candidate.OrgRole == store.OrgRoleAdmin && candidate.Status == store.UserStatusActive {
				activeOrgAdmins++
			}
		}
		if activeOrgAdmins <= 1 {
			return store.User{}, store.ErrLastOrgAdmin
		}
	}
	prev := u.OrgRole
	now := time.Now().UTC()
	u.OrgRole = input.OrgRole
	u.UpdatedAt = now
	s.usersByID[u.ID] = u
	s.usersByEmail[u.Email] = u
	targetType := "user"
	targetID := u.ID.String()
	raw, _ := json.Marshal(map[string]any{"previous_org_role": prev, "org_role": u.OrgRole})
	s.auditEntries = append(s.auditEntries, store.AuditEntry{
		ID:            uuid.New(),
		OccurredAt:    now,
		ActorUserID:   input.ActorUserID,
		EventType:     "user.org_role_changed",
		TargetType:    &targetType,
		TargetID:      &targetID,
		Outcome:       store.AuditOutcomeSuccess,
		CorrelationID: input.CorrelationID,
		Details:       raw,
	})
	return u, nil
}

func (s *stubStore) CreateSession(ctx context.Context, input store.CreateSessionInput) (store.Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.usersByID[input.UserID]
	if !ok {
		return store.Session{}, store.ErrNotFound
	}
	now := time.Now().UTC()
	sess := store.Session{
		ID:        uuid.New(),
		UserID:    input.UserID,
		CreatedAt: now,
		ExpiresAt: input.ExpiresAt,
	}
	uCopy := u
	uCopy.PasswordHash = ""
	s.sessionsByHash[input.TokenHash] = store.AuthenticatedSession{
		Session: sess,
		User:    uCopy,
	}
	return sess, nil
}

func (s *stubStore) GetActiveSessionByTokenHash(ctx context.Context, tokenHash [32]byte) (store.AuthenticatedSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.getSessErr != nil {
		return store.AuthenticatedSession{}, s.getSessErr
	}
	as, ok := s.sessionsByHash[tokenHash]
	if !ok || as.Session.RevokedAt != nil || !as.Session.ExpiresAt.After(time.Now().UTC()) {
		return store.AuthenticatedSession{}, store.ErrNotFound
	}
	u, exists := s.usersByID[as.User.ID]
	if !exists || u.Status != store.UserStatusActive {
		return store.AuthenticatedSession{}, store.ErrNotFound
	}
	as.User = u
	as.User.PasswordHash = ""
	return as, nil
}

func (s *stubStore) TouchSession(ctx context.Context, sessionID uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	for k, as := range s.sessionsByHash {
		if as.Session.ID == sessionID {
			as.Session.LastSeenAt = &now
			s.sessionsByHash[k] = as
		}
	}
	return nil
}

func (s *stubStore) RevokeSessionByID(ctx context.Context, input store.RevokeSessionInput) error {
	return store.ErrNotFound
}

func (s *stubStore) RevokeSessionByTokenHash(ctx context.Context, tokenHash [32]byte, correlationID *uuid.UUID) (store.Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	as, ok := s.sessionsByHash[tokenHash]
	if !ok || as.Session.RevokedAt != nil {
		return store.Session{}, store.ErrNotFound
	}
	now := time.Now().UTC()
	as.Session.RevokedAt = &now
	s.sessionsByHash[tokenHash] = as
	return as.Session, nil
}

func (s *stubStore) RevokeAllUserSessions(ctx context.Context, userID uuid.UUID, actorUserID *uuid.UUID, correlationID *uuid.UUID) (int64, error) {
	return 0, nil
}

func (s *stubStore) AppendAuditEntry(ctx context.Context, input store.AuditEntryInput) (store.AuditEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.appendAuditErr != nil {
		return store.AuditEntry{}, s.appendAuditErr
	}
	raw, _ := json.Marshal(input.Details)
	entry := store.AuditEntry{
		ID:            uuid.New(),
		OccurredAt:    time.Now().UTC(),
		EnvironmentID: input.EnvironmentID,
		ActorUserID:   input.ActorUserID,
		EventType:     input.EventType,
		TargetType:    input.TargetType,
		TargetID:      input.TargetID,
		Outcome:       input.Outcome,
		CorrelationID: input.CorrelationID,
		Details:       raw,
	}
	s.auditEntries = append(s.auditEntries, entry)
	return entry, nil
}

func (s *stubStore) CountEnvironments(ctx context.Context) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.envs), nil
}

func (s *stubStore) ListEnvironmentsForUser(ctx context.Context, userID uuid.UUID, limit, offset int) ([]store.Environment, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var items []store.Environment
	for _, env := range s.envs {
		if _, ok := s.memberships[[2]uuid.UUID{userID, env.ID}]; ok {
			items = append(items, env)
		}
	}
	if items == nil {
		items = []store.Environment{}
	}
	return items, len(items), nil
}

func (s *stubStore) CreateEnvironmentWithAdmin(ctx context.Context, input store.CreateEnvironmentWithAdminInput) (store.Environment, store.EnvironmentMembership, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.createEnvErr != nil {
		return store.Environment{}, store.EnvironmentMembership{}, s.createEnvErr
	}
	for _, e := range s.envs {
		if e.Slug == input.Slug {
			return store.Environment{}, store.EnvironmentMembership{}, store.ErrConflict
		}
	}
	now := time.Now().UTC()
	env := store.Environment{
		ID:        uuid.New(),
		Name:      input.Name,
		Slug:      input.Slug,
		Status:    "active",
		CreatedAt: now,
		UpdatedAt: now,
	}
	s.envs = append(s.envs, env)
	m := store.EnvironmentMembership{
		UserID:            input.CreatorUserID,
		EnvironmentID:     env.ID,
		Role:              store.RoleAdmin,
		EnvironmentStatus: "active",
		CreatedAt:         now,
	}
	s.memberships[[2]uuid.UUID{input.CreatorUserID, env.ID}] = m
	return env, m, nil
}

func (s *stubStore) GetEnvironmentMembership(ctx context.Context, userID, environmentID uuid.UUID) (store.EnvironmentMembership, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.memberships[[2]uuid.UUID{userID, environmentID}]
	if !ok {
		return store.EnvironmentMembership{}, store.ErrNotFound
	}
	return m, nil
}

func (s *stubStore) ListUserMemberships(ctx context.Context, userID uuid.UUID) ([]store.EnvironmentMembershipWithEnv, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.EnvironmentMembershipWithEnv
	for _, env := range s.envs {
		if m, ok := s.memberships[[2]uuid.UUID{userID, env.ID}]; ok {
			out = append(out, store.EnvironmentMembershipWithEnv{
				UserID:            userID,
				EnvironmentID:     env.ID,
				EnvironmentName:   env.Name,
				EnvironmentSlug:   env.Slug,
				EnvironmentStatus: env.Status,
				Role:              m.Role,
				CreatedAt:         m.CreatedAt,
			})
		}
	}
	if out == nil {
		out = []store.EnvironmentMembershipWithEnv{}
	}
	return out, nil
}

func (s *stubStore) HasAnyAdminMembership(ctx context.Context, userID uuid.UUID) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hasAdminErr != nil {
		return false, s.hasAdminErr
	}
	for k, m := range s.memberships {
		if k[0] == userID && m.Role == store.RoleAdmin {
			return true, nil
		}
	}
	return false, nil
}

func (s *stubStore) HasAnyMembership(ctx context.Context, userID uuid.UUID) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hasAnyErr != nil {
		return false, s.hasAnyErr
	}
	for k := range s.memberships {
		if k[0] == userID {
			return true, nil
		}
	}
	return false, nil
}

func (s *stubStore) ListEnvironmentMemberships(ctx context.Context, environmentID uuid.UUID, limit, offset int) ([]store.EnvironmentMembershipDetail, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var items []store.EnvironmentMembershipDetail
	for k, m := range s.memberships {
		if k[1] != environmentID {
			continue
		}
		u := s.usersByID[k[0]]
		items = append(items, store.EnvironmentMembershipDetail{
			UserID:        u.ID,
			Email:         u.Email,
			UserStatus:    u.Status,
			EnvironmentID: environmentID,
			Role:          m.Role,
			CreatedAt:     m.CreatedAt,
		})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Email == items[j].Email {
			return items[i].UserID.String() < items[j].UserID.String()
		}
		return items[i].Email < items[j].Email
	})
	total := len(items)
	if offset >= len(items) {
		return []store.EnvironmentMembershipDetail{}, total, nil
	}
	end := offset + limit
	if end > len(items) {
		end = len(items)
	}
	return items[offset:end], total, nil
}

func (s *stubStore) GetEnvironmentMembershipDetail(ctx context.Context, userID, environmentID uuid.UUID) (store.EnvironmentMembershipDetail, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.memberships[[2]uuid.UUID{userID, environmentID}]
	if !ok {
		return store.EnvironmentMembershipDetail{}, store.ErrNotFound
	}
	u := s.usersByID[userID]
	return store.EnvironmentMembershipDetail{
		UserID:        u.ID,
		Email:         u.Email,
		UserStatus:    u.Status,
		EnvironmentID: environmentID,
		Role:          m.Role,
		CreatedAt:     m.CreatedAt,
	}, nil
}

func (s *stubStore) UpsertEnvironmentMembership(ctx context.Context, input store.UpsertMembershipInput) (store.EnvironmentMembership, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !store.IsValidRole(input.Role) {
		return store.EnvironmentMembership{}, store.ErrInvalidInput
	}
	var envFound *store.Environment
	for i := range s.envs {
		if s.envs[i].ID == input.EnvironmentID {
			envFound = &s.envs[i]
			break
		}
	}
	if envFound == nil {
		return store.EnvironmentMembership{}, store.ErrNotFound
	}
	if _, ok := s.usersByID[input.UserID]; !ok {
		return store.EnvironmentMembership{}, store.ErrNotFound
	}
	key := [2]uuid.UUID{input.UserID, input.EnvironmentID}
	prev, existed := s.memberships[key]
	if existed && prev.Role == store.RoleAdmin && input.Role != store.RoleAdmin {
		admins := 0
		for k, m := range s.memberships {
			if k[1] == input.EnvironmentID && m.Role == store.RoleAdmin {
				admins++
			}
		}
		if admins <= 1 {
			return store.EnvironmentMembership{}, store.ErrLastAdmin
		}
	}
	now := time.Now().UTC()
	createdAt := now
	if existed {
		createdAt = prev.CreatedAt
	}
	m := store.EnvironmentMembership{
		UserID:            input.UserID,
		EnvironmentID:     input.EnvironmentID,
		Role:              input.Role,
		EnvironmentStatus: envFound.Status,
		CreatedAt:         createdAt,
	}
	s.memberships[key] = m
	ev := "membership.created"
	details := map[string]any{"role": input.Role}
	if existed {
		ev = "membership.role_changed"
		details["previous_role"] = prev.Role
	}
	raw, _ := json.Marshal(details)
	targetType := "user"
	targetID := input.UserID.String()
	s.auditEntries = append(s.auditEntries, store.AuditEntry{
		ID:            uuid.New(),
		OccurredAt:    now,
		EnvironmentID: &input.EnvironmentID,
		ActorUserID:   input.ActorUserID,
		EventType:     ev,
		TargetType:    &targetType,
		TargetID:      &targetID,
		Outcome:       store.AuditOutcomeSuccess,
		CorrelationID: input.CorrelationID,
		Details:       raw,
	})
	return m, nil
}

func (s *stubStore) DeleteEnvironmentMembership(ctx context.Context, input store.DeleteMembershipInput) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := [2]uuid.UUID{input.UserID, input.EnvironmentID}
	prev, existed := s.memberships[key]
	if !existed {
		return store.ErrNotFound
	}
	if prev.Role == store.RoleAdmin {
		admins := 0
		for k, m := range s.memberships {
			if k[1] == input.EnvironmentID && m.Role == store.RoleAdmin {
				admins++
			}
		}
		if admins <= 1 {
			return store.ErrLastAdmin
		}
	}
	delete(s.memberships, key)
	raw, _ := json.Marshal(map[string]any{"previous_role": prev.Role})
	targetType := "user"
	targetID := input.UserID.String()
	s.auditEntries = append(s.auditEntries, store.AuditEntry{
		ID:            uuid.New(),
		OccurredAt:    time.Now().UTC(),
		EnvironmentID: &input.EnvironmentID,
		ActorUserID:   input.ActorUserID,
		EventType:     "membership.deleted",
		TargetType:    &targetType,
		TargetID:      &targetID,
		Outcome:       store.AuditOutcomeSuccess,
		CorrelationID: input.CorrelationID,
		Details:       raw,
	})
	return nil
}

func newTestHandler(t *testing.T, st *stubStore, verifier AuditVerifier, logger *slog.Logger, extra ...func(*Deps)) http.Handler {
	t.Helper()
	hasher, err := auth.NewPasswordHasher(testArgon2Params, 2)
	if err != nil {
		t.Fatalf("NewPasswordHasher: %v", err)
	}
	sessMgr, err := auth.NewSessionManagerWithHasher(st, time.Hour, hasher)
	if err != nil {
		t.Fatalf("NewSessionManagerWithHasher: %v", err)
	}
	rl, err := auth.NewAuthRateLimiter(auth.RateLimiterConfig{
		IPMaxAttempts:    20,
		IPWindow:         time.Minute,
		EmailMaxAttempts: 5,
		EmailWindow:      time.Minute,
		MaxEntries:       100,
	})
	if err != nil {
		t.Fatalf("NewAuthRateLimiter: %v", err)
	}
	authz, err := auth.NewAuthorizer(st)
	if err != nil {
		t.Fatalf("NewAuthorizer: %v", err)
	}
	deps := Deps{
		Store:          st,
		AuthStore:      st,
		RBACStore:      st,
		PasswordHasher: hasher,
		SessionManager: sessMgr,
		RateLimiter:    rl,
		Authorizer:     authz,
		AuditVerifier:  verifier,
		Logger:         logger,
		Version:        "0.1.0-test",
		Env:            "test",
		SessionTTL:     time.Hour,
		CookieSecure:   false,
		TrustedOrigins: []string{testTrustedOrigin},
	}
	for _, fn := range extra {
		fn(&deps)
	}
	return NewHandler(deps)
}

func seedAuthenticatedSession(t *testing.T, st *stubStore, role string, env store.Environment) (store.User, *http.Cookie) {
	return seedUserWithSession(t, st, store.OrgRoleMember, role, env)
}

func seedUserWithSession(t *testing.T, st *stubStore, orgRole, role string, env store.Environment) (store.User, *http.Cookie) {
	t.Helper()
	hasher, err := auth.NewPasswordHasher(testArgon2Params, 2)
	if err != nil {
		t.Fatalf("NewPasswordHasher: %v", err)
	}
	pwHash, err := hasher.Hash(context.Background(), "strong-test-passphrase")
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	u, err := st.CreateUser(context.Background(), store.CreateUserInput{
		Email:        orgRole + "-" + role + "-" + uuid.NewString()[:8] + "@example.com",
		PasswordHash: pwHash,
		Status:       store.UserStatusActive,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if orgRole != "" && orgRole != store.OrgRoleMember {
		st.mu.Lock()
		u.OrgRole = orgRole
		st.usersByID[u.ID] = u
		st.usersByEmail[u.Email] = u
		st.mu.Unlock()
	}
	if env.ID != uuid.Nil {
		st.mu.Lock()
		envExists := false
		for _, existing := range st.envs {
			if existing.ID == env.ID {
				envExists = true
				break
			}
		}
		if !envExists {
			st.envs = append(st.envs, env)
		}
		if role != "" {
			st.memberships[[2]uuid.UUID{u.ID, env.ID}] = store.EnvironmentMembership{
				UserID:            u.ID,
				EnvironmentID:     env.ID,
				Role:              role,
				EnvironmentStatus: "active",
				CreatedAt:         time.Now().UTC(),
			}
		}
		st.mu.Unlock()
	}
	mgr, err := auth.NewSessionManagerWithHasher(st, time.Hour, hasher)
	if err != nil {
		t.Fatalf("NewSessionManagerWithHasher: %v", err)
	}
	issued, err := mgr.CreateSession(context.Background(), u, nil)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	return u, &http.Cookie{Name: sessionCookieName, Value: issued.Token.Raw()}
}

func fetchCSRF(t *testing.T, h http.Handler) (*http.Cookie, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/csrf", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/auth/csrf = %d: %s", rec.Code, rec.Body.String())
	}
	var payload struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal csrf response: %v", err)
	}
	var csrfCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == csrfCookieName {
			csrfCookie = c
		}
	}
	if csrfCookie == nil || payload.CSRFToken == "" {
		t.Fatalf("missing csrf cookie or token in /auth/csrf response")
	}
	return csrfCookie, payload.CSRFToken
}

func TestHealthAndVersionEndpoints(t *testing.T) {
	st := newStubStore()
	h := newTestHandler(t, st, nil, nil)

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

	unhealthy := newTestHandler(t, &stubStore{pingErr: errors.New("connection refused")}, nil, nil)
	req = httptest.NewRequest(http.MethodGet, "/health/ready", nil)
	rec = httptest.NewRecorder()
	unhealthy.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /health/ready when DB down = %d, want 503", rec.Code)
	}

	// Unauthenticated /api/v1/version must fail closed with 401.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/version", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /api/v1/version = %d, want 401", rec.Code)
	}

	// Authenticated /api/v1/version succeeds without X-AEGIS-Dev-Mode header.
	_, sessCookie := seedAuthenticatedSession(t, st, store.RoleViewer, store.Environment{})
	req = httptest.NewRequest(http.MethodGet, "/api/v1/version", nil)
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("authenticated GET /api/v1/version = %d, want 200", rec.Code)
	}
	if rec.Header().Get("X-AEGIS-Dev-Mode") != "" {
		t.Fatal("unexpected X-AEGIS-Dev-Mode header on authenticated response")
	}
	if !strings.Contains(rec.Body.String(), "0.1.0-test") {
		t.Fatalf("unexpected version body: %s", rec.Body.String())
	}
}

func TestEnvironmentAndAuditHandlers(t *testing.T) {
	envID := uuid.New()
	st := newStubStore()
	_, sessCookie := seedUserWithSession(t, st, store.OrgRoleAdmin, store.RoleAdmin, store.Environment{
		ID:     envID,
		Name:   "Dev",
		Slug:   "dev",
		Status: "active",
	})
	_, envOnlyAdminCookie := seedUserWithSession(t, st, store.OrgRoleMember, store.RoleAdmin, store.Environment{
		ID:     envID,
		Name:   "Dev",
		Slug:   "dev",
		Status: "active",
	})

	h := newTestHandler(t, st, AuditVerifierFunc(func(ctx context.Context) (audit.Report, error) {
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
	}), slog.New(slog.NewJSONHandler(io.Discard, nil)))

	csrfCookie, csrfToken := fetchCSRF(t, h)

	t.Run("unauthenticated endpoints reject", func(t *testing.T) {
		for _, tc := range []struct {
			method string
			path   string
		}{
			{http.MethodGet, "/api/v1/environments"},
			{http.MethodGet, "/api/v1/environments/" + envID.String()},
			{http.MethodGet, "/api/v1/audit"},
			{http.MethodGet, "/api/v1/audit/verify"},
			{http.MethodGet, "/api/v1/auth/me"},
		} {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("%s %s = %d, want 401", tc.method, tc.path, rec.Code)
			}
		}
	})

	t.Run("create environment valid", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/environments", strings.NewReader(`{"name":"Staging","slug":"staging"}`))
		req.Header.Set("Origin", testTrustedOrigin)
		req.Header.Set(csrfHeaderName, csrfToken)
		req.AddCookie(csrfCookie)
		req.AddCookie(sessCookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("status = %d, want 201: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("create environment rejects unknown field", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/environments", strings.NewReader(`{"name":"Staging","slug":"staging","extra":1}`))
		req.Header.Set("Origin", testTrustedOrigin)
		req.Header.Set(csrfHeaderName, csrfToken)
		req.AddCookie(csrfCookie)
		req.AddCookie(sessCookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
	})

	t.Run("create environment conflict maps to 409", func(t *testing.T) {
		st.createEnvErr = store.ErrConflict
		defer func() { st.createEnvErr = nil }()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/environments", strings.NewReader(`{"name":"Staging","slug":"staging"}`))
		req.Header.Set("Origin", testTrustedOrigin)
		req.Header.Set(csrfHeaderName, csrfToken)
		req.AddCookie(csrfCookie)
		req.AddCookie(sessCookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusConflict {
			t.Fatalf("status = %d, want 409", rec.Code)
		}
	})

	t.Run("get environment invalid uuid returns 400", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/environments/not-a-uuid", nil)
		req.AddCookie(sessCookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
	})

	t.Run("get environment without membership returns 403", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/environments/"+uuid.NewString(), nil)
		req.AddCookie(sessCookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", rec.Code)
		}
	})

	t.Run("audit verify returns report", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/audit/verify", nil)
		req.AddCookie(sessCookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
		}
		var rep audit.Report
		if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
			t.Fatalf("unmarshal report: %v", err)
		}
		if !rep.Valid || rep.TotalEntries != 2 {
			t.Fatalf("unexpected report: %+v", rep)
		}
	})

	t.Run("env-only admin denied global org endpoints", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/environments", strings.NewReader(`{"name":"Prod","slug":"prod"}`))
		req.Header.Set("Origin", testTrustedOrigin)
		req.Header.Set(csrfHeaderName, csrfToken)
		req.AddCookie(csrfCookie)
		req.AddCookie(envOnlyAdminCookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("env-only admin POST /environments = %d, want 403", rec.Code)
		}

		req = httptest.NewRequest(http.MethodGet, "/api/v1/audit/verify", nil)
		req.AddCookie(envOnlyAdminCookie)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("env-only admin GET /audit/verify = %d, want 403", rec.Code)
		}
	})
}

func TestPanicRecoveryAndBodyLimit(t *testing.T) {
	var logBuf bytes.Buffer
	st := newStubStore()
	_, sessCookie := seedUserWithSession(t, st, store.OrgRoleAdmin, store.RoleAdmin, store.Environment{
		ID:     uuid.New(),
		Name:   "Dev",
		Slug:   "dev",
		Status: "active",
	})

	h := newTestHandler(t, st, AuditVerifierFunc(func(ctx context.Context) (audit.Report, error) {
		panic("simulated verifier panic")
	}), slog.New(slog.NewJSONHandler(&logBuf, nil)), func(d *Deps) {
		d.MaxBodyBytes = 32
	})

	csrfCookie, csrfToken := fetchCSRF(t, h)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/audit/verify", nil)
	req.Header.Set("Authorization", "Bearer top-secret-token")
	req.AddCookie(sessCookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("panic status = %d, want 500", rec.Code)
	}
	if strings.Contains(logBuf.String(), "top-secret-token") || strings.Contains(logBuf.String(), sessCookie.Value) {
		t.Fatal("access log leaked Authorization header or session cookie")
	}

	oversized := strings.Repeat("a", 64)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/environments", strings.NewReader(`{"name":"`+oversized+`","slug":"a"}`))
	req.Header.Set("Origin", testTrustedOrigin)
	req.Header.Set(csrfHeaderName, csrfToken)
	req.AddCookie(csrfCookie)
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized status = %d, want 413", rec.Code)
	}
}
