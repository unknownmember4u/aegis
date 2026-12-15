package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestUserRedactsPasswordHashInJSONAndLogs(t *testing.T) {
	const fakeHash = "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$aGFzaGhhc2g"
	u := User{
		ID:           uuid.New(),
		Email:        "admin@example.com",
		PasswordHash: fakeHash,
		Status:       UserStatusActive,
		CreatedAt:    time.Now().UTC(),
		UpdatedAt:    time.Now().UTC(),
	}

	rawJSON, err := json.Marshal(u)
	if err != nil {
		t.Fatalf("json.Marshal(User): %v", err)
	}
	if strings.Contains(string(rawJSON), fakeHash) || strings.Contains(string(rawJSON), "password_hash") {
		t.Fatalf("User JSON leaked password hash: %s", string(rawJSON))
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	logger.Info("user", "user", u)
	if strings.Contains(logBuf.String(), fakeHash) || strings.Contains(logBuf.String(), "password_hash") {
		t.Fatalf("User slog output leaked password hash: %s", logBuf.String())
	}
}

func TestValidationHelpers(t *testing.T) {
	for _, r := range []string{RoleViewer, RoleOperator, RoleApprover, RoleAdmin} {
		if !IsValidRole(r) {
			t.Errorf("IsValidRole(%q) = false, want true", r)
		}
	}
	for _, r := range []string{"", "superadmin", "ADMIN", "owner"} {
		if IsValidRole(r) {
			t.Errorf("IsValidRole(%q) = true, want false", r)
		}
	}

	if !IsValidUserStatus(UserStatusActive) || !IsValidUserStatus(UserStatusDisabled) {
		t.Fatal("expected active and disabled user statuses to be valid")
	}
	if IsValidUserStatus("deleted") {
		t.Fatal("expected deleted user status to be invalid")
	}

	if !IsValidOrgRole(OrgRoleMember) || !IsValidOrgRole(OrgRoleAdmin) {
		t.Fatal("expected member and org_admin org roles to be valid")
	}
	for _, r := range []string{"", "admin", "superadmin", "ORG_ADMIN"} {
		if IsValidOrgRole(r) {
			t.Errorf("IsValidOrgRole(%q) = true, want false", r)
		}
	}

	for _, o := range []string{AuditOutcomeSuccess, AuditOutcomeFailure, AuditOutcomeDenied, AuditOutcomePending} {
		if !IsValidAuditOutcome(o) {
			t.Errorf("IsValidAuditOutcome(%q) = false, want true", o)
		}
	}
	if IsValidAuditOutcome("error") {
		t.Fatal("expected error outcome to be invalid")
	}
}

func TestNormalizeEmail(t *testing.T) {
	got, err := normalizeEmail("  Alice.Admin+ops@Example.COM ")
	if err != nil {
		t.Fatalf("normalizeEmail valid failed: %v", err)
	}
	if got != "alice.admin+ops@example.com" {
		t.Fatalf("normalizeEmail = %q, want alice.admin+ops@example.com", got)
	}

	invalid := []string{
		"",
		"   ",
		"not-an-email",
		"Alice <alice@example.com>",
		"bad email@example.com",
		strings.Repeat("a", 250) + "@example.com",
	}
	for _, raw := range invalid {
		if _, err := normalizeEmail(raw); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("normalizeEmail(%q) error = %v, want ErrInvalidInput", raw, err)
		}
	}
}

func TestMarshalSafeAuditDetails(t *testing.T) {
	empty, err := marshalSafeAuditDetails(nil)
	if err != nil || empty != "{}" {
		t.Fatalf("marshalSafeAuditDetails(nil) = (%q, %v), want ({}, nil)", empty, err)
	}

	safe, err := marshalSafeAuditDetails(map[string]any{
		"email":  "admin@example.com",
		"reason": "invalid_credentials",
	})
	if err != nil {
		t.Fatalf("marshalSafeAuditDetails safe failed: %v", err)
	}
	if !strings.Contains(safe, "invalid_credentials") {
		t.Fatalf("unexpected safe json: %s", safe)
	}

	unsafePayloads := []map[string]any{
		{"password": "plain"},
		{"PASSWORD_HASH": "$argon2id$..."},
		{"raw_token": "secret"},
		{"nested": map[string]any{"session_token": "abc"}},
		{"items": []any{map[string]any{"secret": "xyz"}}},
	}
	for _, payload := range unsafePayloads {
		if _, err := marshalSafeAuditDetails(payload); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("marshalSafeAuditDetails(%v) error = %v, want ErrInvalidInput", payload, err)
		}
	}
}

func TestStoreInputGuardsBeforeDB(t *testing.T) {
	var db DB
	ctx := context.Background()
	validHash := sha256.Sum256([]byte("test-token"))

	if _, err := db.BootstrapAdmin(ctx, BootstrapAdminInput{
		Email:        "bad",
		PasswordHash: "hash",
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("BootstrapAdmin invalid email error = %v, want ErrInvalidInput", err)
	}

	if _, err := db.BootstrapAdmin(ctx, BootstrapAdminInput{
		Email:           "admin@example.com",
		PasswordHash:    "hash",
		EnvironmentName: "Prod",
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("BootstrapAdmin partial env error = %v, want ErrInvalidInput", err)
	}

	if _, err := db.CreateUser(ctx, CreateUserInput{
		Email:        "user@example.com",
		PasswordHash: "hash",
		Status:       "pending",
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("CreateUser invalid status error = %v, want ErrInvalidInput", err)
	}

	if _, err := db.CreateSession(ctx, CreateSessionInput{
		UserID:    uuid.New(),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("CreateSession zero tokenHash error = %v, want ErrInvalidInput", err)
	}

	if _, err := db.CreateSession(ctx, CreateSessionInput{
		UserID:    uuid.New(),
		TokenHash: validHash,
		ExpiresAt: time.Now().UTC().Add(-time.Minute),
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("CreateSession past expiry error = %v, want ErrInvalidInput", err)
	}

	if _, err := db.UpsertEnvironmentMembership(ctx, UpsertMembershipInput{
		UserID:        uuid.New(),
		EnvironmentID: uuid.New(),
		Role:          "superuser",
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("UpsertEnvironmentMembership invalid role error = %v, want ErrInvalidInput", err)
	}

	if _, _, err := db.ListEnvironmentsForUser(ctx, uuid.New(), 0, 0); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("ListEnvironmentsForUser invalid limit error = %v, want ErrInvalidInput", err)
	}

	if _, err := db.AppendAuditEntry(ctx, AuditEntryInput{
		EventType: "",
		Outcome:   AuditOutcomeSuccess,
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("AppendAuditEntry empty event_type error = %v, want ErrInvalidInput", err)
	}

	if _, err := db.UpdateUserOrgRole(ctx, UpdateUserOrgRoleInput{
		UserID:  uuid.Nil,
		OrgRole: OrgRoleAdmin,
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("UpdateUserOrgRole nil user error = %v, want ErrInvalidInput", err)
	}

	if _, err := db.UpdateUserOrgRole(ctx, UpdateUserOrgRoleInput{
		UserID:  uuid.New(),
		OrgRole: "superuser",
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("UpdateUserOrgRole invalid org_role error = %v, want ErrInvalidInput", err)
	}
}
