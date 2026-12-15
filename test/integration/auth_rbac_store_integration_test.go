//go:build integration

package integration_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/unknownmember4u/aegis/internal/audit"
	"github.com/unknownmember4u/aegis/internal/store"
)

func TestStoreBootstrapRaceSafeAndProvisioning(t *testing.T) {
	_, appStore := setupIsolatedTestDB(t)
	ctx := context.Background()

	hasUsers, err := appStore.HasUsers(ctx)
	if err != nil {
		t.Fatalf("HasUsers: %v", err)
	}
	if hasUsers {
		t.Fatal("expected empty users table on fresh DB")
	}

	const workers = 8
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	results := make(chan store.BootstrapAdminResult, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			res, err := appStore.BootstrapAdmin(ctx, store.BootstrapAdminInput{
				Email:           fmt.Sprintf("admin-%d@example.com", idx),
				PasswordHash:    "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$aGFzaGhhc2g",
				EnvironmentName: "Default Production",
				EnvironmentSlug: "default-prod",
			})
			if err != nil {
				errs <- err
				return
			}
			results <- res
		}(i)
	}
	close(start)
	wg.Wait()
	close(errs)
	close(results)

	var succeeded []store.BootstrapAdminResult
	for res := range results {
		succeeded = append(succeeded, res)
	}
	if len(succeeded) != 1 {
		t.Fatalf("expected exactly 1 bootstrap winner, got %d", len(succeeded))
	}
	winner := succeeded[0]
	if winner.Environment == nil || winner.Membership == nil {
		t.Fatalf("expected initial environment and admin membership on bootstrap result: %+v", winner)
	}
	if winner.Membership.Role != store.RoleAdmin {
		t.Fatalf("bootstrap membership role = %q, want admin", winner.Membership.Role)
	}
	if winner.User.OrgRole != store.OrgRoleAdmin {
		t.Fatalf("bootstrap user org_role = %q, want org_admin", winner.User.OrgRole)
	}

	closedCount := 0
	for err := range errs {
		if !errors.Is(err, store.ErrBootstrapCompleted) {
			t.Fatalf("unexpected concurrent bootstrap error: %v", err)
		}
		closedCount++
	}
	if closedCount != workers-1 {
		t.Fatalf("expected %d ErrBootstrapCompleted errors, got %d", workers-1, closedCount)
	}

	// Subsequent bootstrap after completion must fail closed.
	if _, err := appStore.BootstrapAdmin(ctx, store.BootstrapAdminInput{
		Email:        "attacker@example.com",
		PasswordHash: "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$aGFzaGhhc2g",
	}); !errors.Is(err, store.ErrBootstrapCompleted) {
		t.Fatalf("post-bootstrap call error = %v, want ErrBootstrapCompleted", err)
	}

	// Provisioning a second user succeeds; duplicate case-insensitive email conflicts.
	provisioned, err := appStore.CreateUser(ctx, store.CreateUserInput{
		Email:        "  Operator.One@Example.COM ",
		PasswordHash: "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$b3RoZXJoYXNo",
		ActorUserID:  &winner.User.ID,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if provisioned.Email != "operator.one@example.com" {
		t.Fatalf("normalized email = %q, want operator.one@example.com", provisioned.Email)
	}
	if provisioned.OrgRole != store.OrgRoleMember {
		t.Fatalf("provisioned user org_role = %q, want member", provisioned.OrgRole)
	}

	if _, err := appStore.CreateUser(ctx, store.CreateUserInput{
		Email:        "operator.one@example.com",
		PasswordHash: "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$b3RoZXJoYXNo",
		ActorUserID:  &winner.User.ID,
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate email error = %v, want ErrConflict", err)
	}

	// GetUserByEmail returns PasswordHash for auth verification; GetUserByID excludes it.
	byEmail, err := appStore.GetUserByEmail(ctx, "OPERATOR.ONE@example.com")
	if err != nil {
		t.Fatalf("GetUserByEmail: %v", err)
	}
	if byEmail.PasswordHash == "" {
		t.Fatal("expected PasswordHash from GetUserByEmail")
	}
	byID, err := appStore.GetUserByID(ctx, provisioned.ID)
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if byID.PasswordHash != "" {
		t.Fatal("expected GetUserByID not to load PasswordHash")
	}

	// Verify audit chain integrity after bootstrap + provisioning.
	rep, err := audit.VerifyChain(ctx, appStore.Raw())
	if err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	if !rep.Valid || rep.TotalEntries != 3 || !rep.ChainHeadValid {
		t.Fatalf("unexpected audit report: %+v", rep)
	}
}

func TestStoreSessionsLifecycleAndAuditIntegrity(t *testing.T) {
	adminDB, appStore := setupIsolatedTestDB(t)
	ctx := context.Background()

	// Bootstrap admin without an environment to also exercise nullable audit environment_id.
	boot, err := appStore.BootstrapAdmin(ctx, store.BootstrapAdminInput{
		Email:        "secadmin@example.com",
		PasswordHash: "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$aGFzaGhhc2g",
	})
	if err != nil {
		t.Fatalf("BootstrapAdmin: %v", err)
	}

	otherUser, err := appStore.CreateUser(ctx, store.CreateUserInput{
		Email:        "viewer@example.com",
		PasswordHash: "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$aGFzaGhhc2g",
		ActorUserID:  &boot.User.ID,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	// Create session with SHA-256 hash.
	rawToken := "test-raw-session-token-never-stored"
	tokenHash := sha256.Sum256([]byte(rawToken))
	sess, err := appStore.CreateSession(ctx, store.CreateSessionInput{
		UserID:      boot.User.ID,
		TokenHash:   tokenHash,
		ExpiresAt:   time.Now().UTC().Add(time.Hour),
		RecordAudit: true,
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	// Duplicate token hash must fail with ErrConflict.
	if _, err := appStore.CreateSession(ctx, store.CreateSessionInput{
		UserID:    boot.User.ID,
		TokenHash: tokenHash,
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate token_hash error = %v, want ErrConflict", err)
	}

	// Non-existent user must fail with ErrNotFound.
	if _, err := appStore.CreateSession(ctx, store.CreateSessionInput{
		UserID:    uuid.New(),
		TokenHash: sha256.Sum256([]byte("unknown-user-token")),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing user session error = %v, want ErrNotFound", err)
	}

	// Active lookup resolves user without password hash.
	authSess, err := appStore.GetActiveSessionByTokenHash(ctx, tokenHash)
	if err != nil {
		t.Fatalf("GetActiveSessionByTokenHash: %v", err)
	}
	if authSess.Session.ID != sess.ID || authSess.User.ID != boot.User.ID || authSess.User.PasswordHash != "" {
		t.Fatalf("unexpected AuthenticatedSession: %+v", authSess)
	}

	if err := appStore.TouchSession(ctx, sess.ID); err != nil {
		t.Fatalf("TouchSession: %v", err)
	}

	// Different owner cannot revoke another user's session when OwnerUserID is enforced.
	if err := appStore.RevokeSessionByID(ctx, store.RevokeSessionInput{
		SessionID:   sess.ID,
		OwnerUserID: &otherUser.ID,
	}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-owner RevokeSessionByID error = %v, want ErrNotFound", err)
	}

	// Logout revokes by token hash and appends auth.logout audit entry.
	revoked, err := appStore.RevokeSessionByTokenHash(ctx, tokenHash, nil)
	if err != nil {
		t.Fatalf("RevokeSessionByTokenHash: %v", err)
	}
	if revoked.RevokedAt == nil {
		t.Fatal("expected RevokedAt to be populated")
	}

	// Revoked session must no longer authenticate.
	if _, err := appStore.GetActiveSessionByTokenHash(ctx, tokenHash); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("revoked session lookup error = %v, want ErrNotFound", err)
	}

	// Expired session must fail closed.
	expHash := sha256.Sum256([]byte("expired-token"))
	expSess, err := appStore.CreateSession(ctx, store.CreateSessionInput{
		UserID:    boot.User.ID,
		TokenHash: expHash,
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("CreateSession for expiry test: %v", err)
	}
	mustExec(t, adminDB, `UPDATE sessions SET expires_at = created_at + interval '1 millisecond' WHERE id = $1`, expSess.ID)
	time.Sleep(10 * time.Millisecond)
	if _, err := appStore.GetActiveSessionByTokenHash(ctx, expHash); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expired session lookup error = %v, want ErrNotFound", err)
	}

	// Disabling a user revokes active sessions and blocks lookup.
	viewerHash := sha256.Sum256([]byte("viewer-active-token"))
	if _, err := appStore.CreateSession(ctx, store.CreateSessionInput{
		UserID:    otherUser.ID,
		TokenHash: viewerHash,
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatalf("CreateSession viewer: %v", err)
	}
	if _, err := appStore.UpdateUserStatus(ctx, store.UpdateUserStatusInput{
		UserID:      otherUser.ID,
		Status:      store.UserStatusDisabled,
		ActorUserID: &boot.User.ID,
	}); err != nil {
		t.Fatalf("UpdateUserStatus disabled: %v", err)
	}
	if _, err := appStore.GetActiveSessionByTokenHash(ctx, viewerHash); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("disabled user session lookup error = %v, want ErrNotFound", err)
	}

	// Record a global failed login audit entry with nil environment_id and nil actor_user_id.
	if _, err := appStore.AppendAuditEntry(ctx, store.AuditEntryInput{
		EventType: "auth.login.failed",
		Outcome:   store.AuditOutcomeFailure,
		Details: map[string]any{
			"reason": "invalid_credentials",
		},
	}); err != nil {
		t.Fatalf("AppendAuditEntry global failure: %v", err)
	}

	// Verify audit chain across nullable environment_id entries.
	entries, total, err := appStore.ListAuditEntries(ctx, store.AuditFilter{Limit: 50, Offset: 0})
	if err != nil {
		t.Fatalf("ListAuditEntries: %v", err)
	}
	if total != 6 || len(entries) != 6 {
		t.Fatalf("expected 6 audit entries, got total=%d len=%d", total, len(entries))
	}
	for _, e := range entries {
		if e.EnvironmentID != nil {
			t.Fatalf("expected nil EnvironmentID on global auth audit entry %s, got %s", e.EventType, *e.EnvironmentID)
		}
	}

	rep, err := audit.VerifyChain(ctx, appStore.Raw())
	if err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	if !rep.Valid || rep.TotalEntries != 6 || !rep.ChainHeadValid {
		t.Fatalf("unexpected audit verification report with nullable environment_id: %+v", rep)
	}
}

func TestStoreEnvironmentMembershipsIsolationAndLastAdminProtection(t *testing.T) {
	_, appStore := setupIsolatedTestDB(t)
	ctx := context.Background()

	boot, err := appStore.BootstrapAdmin(ctx, store.BootstrapAdminInput{
		Email:        "admin1@example.com",
		PasswordHash: "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$aGFzaGhhc2g",
	})
	if err != nil {
		t.Fatalf("BootstrapAdmin: %v", err)
	}
	admin2, err := appStore.CreateUser(ctx, store.CreateUserInput{
		Email:        "admin2@example.com",
		PasswordHash: "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$aGFzaGhhc2g",
		ActorUserID:  &boot.User.ID,
	})
	if err != nil {
		t.Fatalf("CreateUser admin2: %v", err)
	}
	viewer, err := appStore.CreateUser(ctx, store.CreateUserInput{
		Email:        "viewer1@example.com",
		PasswordHash: "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$aGFzaGhhc2g",
		ActorUserID:  &boot.User.ID,
	})
	if err != nil {
		t.Fatalf("CreateUser viewer: %v", err)
	}

	env1, m1, err := appStore.CreateEnvironmentWithAdmin(ctx, store.CreateEnvironmentWithAdminInput{
		Name:          "Env One",
		Slug:          "env-one",
		CreatorUserID: boot.User.ID,
	})
	if err != nil {
		t.Fatalf("CreateEnvironmentWithAdmin env1: %v", err)
	}
	if m1.Role != store.RoleAdmin {
		t.Fatalf("creator role = %q, want admin", m1.Role)
	}

	env2, _, err := appStore.CreateEnvironmentWithAdmin(ctx, store.CreateEnvironmentWithAdminInput{
		Name:          "Env Two",
		Slug:          "env-two",
		CreatorUserID: admin2.ID,
	})
	if err != nil {
		t.Fatalf("CreateEnvironmentWithAdmin env2: %v", err)
	}

	// Isolation: admin1 sees only env1, not env2.
	envs1, total1, err := appStore.ListEnvironmentsForUser(ctx, boot.User.ID, 50, 0)
	if err != nil {
		t.Fatalf("ListEnvironmentsForUser admin1: %v", err)
	}
	if total1 != 1 || len(envs1) != 1 || envs1[0].ID != env1.ID {
		t.Fatalf("admin1 visible environments = %+v, want only %s", envs1, env1.ID)
	}
	if _, err := appStore.GetEnvironmentMembership(ctx, boot.User.ID, env2.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("admin1 membership in env2 error = %v, want ErrNotFound", err)
	}

	// AccessibleByUserID audit filter isolates env1 audit entries from env2.
	env1Audit, totalAudit1, err := appStore.ListAuditEntries(ctx, store.AuditFilter{
		AccessibleByUserID: &boot.User.ID,
		Limit:              50,
		Offset:             0,
	})
	if err != nil {
		t.Fatalf("ListAuditEntries scoped to admin1: %v", err)
	}
	if totalAudit1 != 1 || len(env1Audit) != 1 || env1Audit[0].EnvironmentID == nil || *env1Audit[0].EnvironmentID != env1.ID {
		t.Fatalf("unexpected scoped audit entries for admin1: %+v", env1Audit)
	}

	// Grant viewer role in env1.
	if _, err := appStore.UpsertEnvironmentMembership(ctx, store.UpsertMembershipInput{
		UserID:        viewer.ID,
		EnvironmentID: env1.ID,
		Role:          store.RoleViewer,
		ActorUserID:   &boot.User.ID,
	}); err != nil {
		t.Fatalf("UpsertEnvironmentMembership viewer: %v", err)
	}

	// Sole admin cannot be demoted or deleted.
	if _, err := appStore.UpsertEnvironmentMembership(ctx, store.UpsertMembershipInput{
		UserID:        boot.User.ID,
		EnvironmentID: env1.ID,
		Role:          store.RoleOperator,
		ActorUserID:   &boot.User.ID,
	}); !errors.Is(err, store.ErrLastAdmin) {
		t.Fatalf("demoting last admin error = %v, want ErrLastAdmin", err)
	}
	if err := appStore.DeleteEnvironmentMembership(ctx, store.DeleteMembershipInput{
		UserID:        boot.User.ID,
		EnvironmentID: env1.ID,
		ActorUserID:   &boot.User.ID,
	}); !errors.Is(err, store.ErrLastAdmin) {
		t.Fatalf("deleting last admin error = %v, want ErrLastAdmin", err)
	}

	// Add second admin to env1, then race concurrent removals of both admins: only one may succeed.
	if _, err := appStore.UpsertEnvironmentMembership(ctx, store.UpsertMembershipInput{
		UserID:        admin2.ID,
		EnvironmentID: env1.ID,
		Role:          store.RoleAdmin,
		ActorUserID:   &boot.User.ID,
	}); err != nil {
		t.Fatalf("UpsertEnvironmentMembership second admin: %v", err)
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	raceErrs := make(chan error, 2)
	for _, uid := range []uuid.UUID{boot.User.ID, admin2.ID} {
		wg.Add(1)
		go func(target uuid.UUID) {
			defer wg.Done()
			<-start
			raceErrs <- appStore.DeleteEnvironmentMembership(ctx, store.DeleteMembershipInput{
				UserID:        target,
				EnvironmentID: env1.ID,
				ActorUserID:   &boot.User.ID,
			})
		}(uid)
	}
	close(start)
	wg.Wait()
	close(raceErrs)

	var okCount, lastAdminCount int
	for e := range raceErrs {
		switch {
		case e == nil:
			okCount++
		case errors.Is(e, store.ErrLastAdmin):
			lastAdminCount++
		default:
			t.Fatalf("unexpected concurrent delete admin error: %v", e)
		}
	}
	if okCount != 1 || lastAdminCount != 1 {
		t.Fatalf("concurrent last-admin delete: ok=%d lastAdmin=%d, want 1 and 1", okCount, lastAdminCount)
	}

	rep, err := audit.VerifyChain(ctx, appStore.Raw())
	if err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	if !rep.Valid || !rep.ChainHeadValid {
		t.Fatalf("unexpected audit report: %+v", rep)
	}
}

func TestStoreOrgRoleLifecycleAndMembershipDetail(t *testing.T) {
	_, appStore := setupIsolatedTestDB(t)
	ctx := context.Background()

	boot, err := appStore.BootstrapAdmin(ctx, store.BootstrapAdminInput{
		Email:           "org-admin1@example.com",
		PasswordHash:    "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$aGFzaGhhc2g",
		EnvironmentName: "Alpha",
		EnvironmentSlug: "alpha",
	})
	if err != nil {
		t.Fatalf("BootstrapAdmin: %v", err)
	}

	user2, err := appStore.CreateUser(ctx, store.CreateUserInput{
		Email:        "member2@example.com",
		PasswordHash: "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$aGFzaGhhc2g",
		ActorUserID:  &boot.User.ID,
	})
	if err != nil {
		t.Fatalf("CreateUser user2: %v", err)
	}

	// Cannot disable or demote sole active org_admin.
	if _, err := appStore.UpdateUserStatus(ctx, store.UpdateUserStatusInput{
		UserID:      boot.User.ID,
		Status:      store.UserStatusDisabled,
		ActorUserID: &boot.User.ID,
	}); !errors.Is(err, store.ErrLastOrgAdmin) {
		t.Fatalf("disabling last active org_admin error = %v, want ErrLastOrgAdmin", err)
	}
	if _, err := appStore.UpdateUserOrgRole(ctx, store.UpdateUserOrgRoleInput{
		UserID:      boot.User.ID,
		OrgRole:     store.OrgRoleMember,
		ActorUserID: &boot.User.ID,
	}); !errors.Is(err, store.ErrLastOrgAdmin) {
		t.Fatalf("demoting last active org_admin error = %v, want ErrLastOrgAdmin", err)
	}

	// Promote user2 to org_admin, then race concurrent demotions of both org_admins.
	promoted, err := appStore.UpdateUserOrgRole(ctx, store.UpdateUserOrgRoleInput{
		UserID:      user2.ID,
		OrgRole:     store.OrgRoleAdmin,
		ActorUserID: &boot.User.ID,
	})
	if err != nil {
		t.Fatalf("promote user2 to org_admin: %v", err)
	}
	if promoted.OrgRole != store.OrgRoleAdmin {
		t.Fatalf("promoted org_role = %q, want org_admin", promoted.OrgRole)
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, uid := range []uuid.UUID{boot.User.ID, user2.ID} {
		wg.Add(1)
		go func(target uuid.UUID) {
			defer wg.Done()
			<-start
			_, err := appStore.UpdateUserOrgRole(ctx, store.UpdateUserOrgRoleInput{
				UserID:      target,
				OrgRole:     store.OrgRoleMember,
				ActorUserID: &boot.User.ID,
			})
			errs <- err
		}(uid)
	}
	close(start)
	wg.Wait()
	close(errs)

	okCount, lastOrgAdminCount := 0, 0
	for e := range errs {
		switch {
		case e == nil:
			okCount++
		case errors.Is(e, store.ErrLastOrgAdmin):
			lastOrgAdminCount++
		default:
			t.Fatalf("unexpected concurrent org_role demotion error: %v", e)
		}
	}
	if okCount != 1 || lastOrgAdminCount != 1 {
		t.Fatalf("concurrent org_admin demote: ok=%d lastOrgAdmin=%d, want 1 and 1", okCount, lastOrgAdminCount)
	}

	// Membership detail + pagination + standardized audit events.
	if _, err := appStore.UpsertEnvironmentMembership(ctx, store.UpsertMembershipInput{
		UserID:        user2.ID,
		EnvironmentID: boot.Environment.ID,
		Role:          store.RoleOperator,
		ActorUserID:   &boot.User.ID,
	}); err != nil {
		t.Fatalf("UpsertEnvironmentMembership create: %v", err)
	}
	if _, err := appStore.UpsertEnvironmentMembership(ctx, store.UpsertMembershipInput{
		UserID:        user2.ID,
		EnvironmentID: boot.Environment.ID,
		Role:          store.RoleApprover,
		ActorUserID:   &boot.User.ID,
	}); err != nil {
		t.Fatalf("UpsertEnvironmentMembership update: %v", err)
	}

	detail, err := appStore.GetEnvironmentMembershipDetail(ctx, user2.ID, boot.Environment.ID)
	if err != nil {
		t.Fatalf("GetEnvironmentMembershipDetail: %v", err)
	}
	if detail.Role != store.RoleApprover || detail.Email != "member2@example.com" || detail.UserStatus != store.UserStatusActive {
		t.Fatalf("unexpected membership detail: %+v", detail)
	}

	items, total, err := appStore.ListEnvironmentMemberships(ctx, boot.Environment.ID, 1, 1)
	if err != nil {
		t.Fatalf("ListEnvironmentMemberships: %v", err)
	}
	if total != 2 || len(items) != 1 {
		t.Fatalf("unexpected paginated memberships: total=%d len=%d", total, len(items))
	}

	if err := appStore.DeleteEnvironmentMembership(ctx, store.DeleteMembershipInput{
		UserID:        user2.ID,
		EnvironmentID: boot.Environment.ID,
		ActorUserID:   &boot.User.ID,
	}); err != nil {
		t.Fatalf("DeleteEnvironmentMembership: %v", err)
	}

	entries, _, err := appStore.ListAuditEntries(ctx, store.AuditFilter{Limit: 50, Offset: 0})
	if err != nil {
		t.Fatalf("ListAuditEntries: %v", err)
	}
	seenEvents := map[string]bool{}
	for _, entry := range entries {
		seenEvents[entry.EventType] = true
	}
	for _, expected := range []string{"user.provisioned", "user.org_role_changed", "membership.created", "membership.role_changed", "membership.deleted"} {
		if !seenEvents[expected] {
			t.Fatalf("missing expected audit event %q in PostgreSQL audit log", expected)
		}
	}

	rep, err := audit.VerifyChain(ctx, appStore.Raw())
	if err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	if !rep.Valid || !rep.ChainHeadValid {
		t.Fatalf("unexpected audit report: %+v", rep)
	}
}
