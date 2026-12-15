package auth

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/unknownmember4u/aegis/internal/store"
)

func TestRolePermissionMatrix(t *testing.T) {
	expected := map[string]map[Permission]bool{
		store.RoleViewer: {
			PermEnvironmentRead:  true,
			PermAuditRead:        true,
			PermActionPropose:    false,
			PermActionExecute:    false,
			PermActionApprove:    false,
			PermEnvironmentAdmin: false,
			PermMembershipManage: false,
		},
		store.RoleOperator: {
			PermEnvironmentRead:  true,
			PermAuditRead:        true,
			PermActionPropose:    true,
			PermActionExecute:    true,
			PermActionApprove:    false, // separation of duties
			PermEnvironmentAdmin: false,
			PermMembershipManage: false,
		},
		store.RoleApprover: {
			PermEnvironmentRead:  true,
			PermAuditRead:        true,
			PermActionPropose:    false, // separation of duties
			PermActionExecute:    false, // separation of duties
			PermActionApprove:    true,
			PermEnvironmentAdmin: false,
			PermMembershipManage: false,
		},
		store.RoleAdmin: {
			PermEnvironmentRead:  true,
			PermAuditRead:        true,
			PermActionPropose:    true,
			PermActionExecute:    true,
			PermActionApprove:    true,
			PermEnvironmentAdmin: true,
			PermMembershipManage: true,
		},
	}

	allPerms := AllPermissions()
	for role, matrix := range expected {
		if len(matrix) != len(allPerms) {
			t.Fatalf("role %q matrix length %d != AllPermissions %d", role, len(matrix), len(allPerms))
		}
		for _, perm := range allPerms {
			want := matrix[perm]
			t.Run(role+"/"+string(perm), func(t *testing.T) {
				if got := RoleHasPermission(role, perm); got != want {
					t.Fatalf("RoleHasPermission(%q, %q) = %v, want %v", role, perm, got, want)
				}
			})
		}
	}

	// Unknown roles and unknown permissions must fail closed.
	for _, badRole := range []string{"", "superadmin", "owner", "ADMIN", "org_admin"} {
		for _, perm := range allPerms {
			if RoleHasPermission(badRole, perm) {
				t.Fatalf("unknown role %q unexpectedly granted %q", badRole, perm)
			}
		}
	}
	for _, role := range []string{store.RoleViewer, store.RoleOperator, store.RoleApprover, store.RoleAdmin} {
		for _, badPerm := range []Permission{"", "shell:exec", "environment:delete", "audit:verify", "user:provision", "unknown:perm"} {
			if RoleHasPermission(role, badPerm) {
				t.Fatalf("role %q unexpectedly granted unknown/non-env perm %q", role, badPerm)
			}
		}
	}
}

func TestOrgRolePermissionMatrix(t *testing.T) {
	expected := map[string]map[OrgPermission]bool{
		store.OrgRoleMember: {
			PermOrgEnvironmentCreate: false,
			PermOrgUserProvision:     false,
			PermOrgAuditVerify:       false,
			PermOrgUserManageRoles:   false,
		},
		store.OrgRoleAdmin: {
			PermOrgEnvironmentCreate: true,
			PermOrgUserProvision:     true,
			PermOrgAuditVerify:       true,
			PermOrgUserManageRoles:   true,
		},
	}

	allOrgPerms := AllOrgPermissions()
	for role, matrix := range expected {
		if len(matrix) != len(allOrgPerms) {
			t.Fatalf("org role %q matrix length %d != AllOrgPermissions %d", role, len(matrix), len(allOrgPerms))
		}
		for _, perm := range allOrgPerms {
			want := matrix[perm]
			if got := OrgRoleHasPermission(role, perm); got != want {
				t.Fatalf("OrgRoleHasPermission(%q, %q) = %v, want %v", role, perm, got, want)
			}
		}
	}

	for _, badRole := range []string{"", "admin", "viewer", "superadmin"} {
		for _, perm := range allOrgPerms {
			if OrgRoleHasPermission(badRole, perm) {
				t.Fatalf("invalid org role %q unexpectedly granted %q", badRole, perm)
			}
		}
	}
	for _, role := range []string{store.OrgRoleMember, store.OrgRoleAdmin} {
		if OrgRoleHasPermission(role, OrgPermission("unknown:org")) {
			t.Fatalf("org role %q granted unknown permission", role)
		}
	}
}

type stubRBACStore struct {
	memberships map[[2]uuid.UUID]store.EnvironmentMembership
	err         error
}

func (s *stubRBACStore) CountEnvironments(ctx context.Context) (int, error) { return 0, nil }
func (s *stubRBACStore) ListEnvironmentsForUser(ctx context.Context, userID uuid.UUID, limit, offset int) ([]store.Environment, int, error) {
	return nil, 0, nil
}
func (s *stubRBACStore) CreateEnvironmentWithAdmin(ctx context.Context, input store.CreateEnvironmentWithAdminInput) (store.Environment, store.EnvironmentMembership, error) {
	return store.Environment{}, store.EnvironmentMembership{}, nil
}
func (s *stubRBACStore) GetEnvironmentMembership(ctx context.Context, userID, environmentID uuid.UUID) (store.EnvironmentMembership, error) {
	if s.err != nil {
		return store.EnvironmentMembership{}, s.err
	}
	m, ok := s.memberships[[2]uuid.UUID{userID, environmentID}]
	if !ok {
		return store.EnvironmentMembership{}, store.ErrNotFound
	}
	return m, nil
}
func (s *stubRBACStore) ListUserMemberships(ctx context.Context, userID uuid.UUID) ([]store.EnvironmentMembershipWithEnv, error) {
	return nil, nil
}
func (s *stubRBACStore) HasAnyAdminMembership(ctx context.Context, userID uuid.UUID) (bool, error) {
	return false, nil
}
func (s *stubRBACStore) HasAnyMembership(ctx context.Context, userID uuid.UUID) (bool, error) {
	return false, nil
}
func (s *stubRBACStore) ListEnvironmentMemberships(ctx context.Context, environmentID uuid.UUID, limit, offset int) ([]store.EnvironmentMembershipDetail, int, error) {
	return nil, 0, nil
}
func (s *stubRBACStore) GetEnvironmentMembershipDetail(ctx context.Context, userID, environmentID uuid.UUID) (store.EnvironmentMembershipDetail, error) {
	return store.EnvironmentMembershipDetail{}, store.ErrNotFound
}
func (s *stubRBACStore) UpsertEnvironmentMembership(ctx context.Context, input store.UpsertMembershipInput) (store.EnvironmentMembership, error) {
	return store.EnvironmentMembership{}, nil
}
func (s *stubRBACStore) DeleteEnvironmentMembership(ctx context.Context, input store.DeleteMembershipInput) error {
	return nil
}

func TestAuthorizerEnvironmentIsolationAndFailClosed(t *testing.T) {
	if _, err := NewAuthorizer(nil); err == nil {
		t.Fatal("expected error for nil RBACStore")
	}

	userA := uuid.New()
	orgAdminNoEnv := uuid.New()
	env1 := uuid.New()
	env2 := uuid.New()

	st := &stubRBACStore{
		memberships: map[[2]uuid.UUID]store.EnvironmentMembership{
			{userA, env1}: {
				UserID:            userA,
				EnvironmentID:     env1,
				Role:              store.RoleAdmin,
				EnvironmentStatus: "active",
			},
		},
	}
	authz, err := NewAuthorizer(st)
	if err != nil {
		t.Fatalf("NewAuthorizer: %v", err)
	}
	ctx := context.Background()

	// Admin on env1 is authorized on env1.
	m, err := authz.AuthorizeEnvironment(ctx, userA, env1, PermMembershipManage)
	if err != nil || m.Role != store.RoleAdmin {
		t.Fatalf("AuthorizeEnvironment env1 = (%+v, %v), want admin", m, err)
	}

	// Admin on env1 has zero access on env2 (no global role inheritance).
	if _, err := authz.AuthorizeEnvironment(ctx, userA, env2, PermEnvironmentRead); !errors.Is(err, ErrForbidden) {
		t.Fatalf("cross-environment authz error = %v, want ErrForbidden", err)
	}

	// org_admin does NOT automatically become a member of env1 or env2.
	if _, err := authz.AuthorizeEnvironment(ctx, orgAdminNoEnv, env1, PermEnvironmentRead); !errors.Is(err, ErrForbidden) {
		t.Fatalf("org_admin without membership got env access: %v", err)
	}

	// Environment admin with org_role=member has zero organization permissions.
	envAdminUser := store.User{ID: userA, Status: store.UserStatusActive, OrgRole: store.OrgRoleMember}
	for _, orgPerm := range AllOrgPermissions() {
		if err := authz.AuthorizeOrg(ctx, envAdminUser, orgPerm); !errors.Is(err, ErrForbidden) {
			t.Fatalf("member user unexpectedly granted org perm %q: %v", orgPerm, err)
		}
	}

	// Active org_admin has org permissions; disabled org_admin fails closed.
	orgAdminUser := store.User{ID: orgAdminNoEnv, Status: store.UserStatusActive, OrgRole: store.OrgRoleAdmin}
	for _, orgPerm := range AllOrgPermissions() {
		if err := authz.AuthorizeOrg(ctx, orgAdminUser, orgPerm); err != nil {
			t.Fatalf("active org_admin denied %q: %v", orgPerm, err)
		}
	}
	disabledOrgAdmin := store.User{ID: orgAdminNoEnv, Status: store.UserStatusDisabled, OrgRole: store.OrgRoleAdmin}
	if err := authz.AuthorizeOrg(ctx, disabledOrgAdmin, PermOrgEnvironmentCreate); !errors.Is(err, ErrForbidden) {
		t.Fatalf("disabled org_admin granted org perm: %v", err)
	}

	// Disabled environment fails closed even for admin.
	st.memberships[[2]uuid.UUID{userA, env1}] = store.EnvironmentMembership{
		UserID:            userA,
		EnvironmentID:     env1,
		Role:              store.RoleAdmin,
		EnvironmentStatus: "disabled",
	}
	if _, err := authz.AuthorizeEnvironment(ctx, userA, env1, PermEnvironmentRead); !errors.Is(err, ErrForbidden) {
		t.Fatalf("disabled environment authz error = %v, want ErrForbidden", err)
	}

	// Nil UUIDs and unknown permissions fail closed.
	if _, err := authz.AuthorizeEnvironment(ctx, uuid.Nil, env1, PermEnvironmentRead); !errors.Is(err, ErrForbidden) {
		t.Fatalf("nil userID error = %v, want ErrForbidden", err)
	}
	if _, err := authz.AuthorizeEnvironment(ctx, userA, uuid.Nil, PermEnvironmentRead); !errors.Is(err, ErrForbidden) {
		t.Fatalf("nil envID error = %v, want ErrForbidden", err)
	}
	if _, err := authz.AuthorizeEnvironment(ctx, userA, env1, Permission("unknown:perm")); !errors.Is(err, ErrForbidden) {
		t.Fatalf("unknown perm error = %v, want ErrForbidden", err)
	}

	// Persistence errors remain distinguishable from ErrForbidden.
	dbErr := errors.New("db timeout")
	st.err = dbErr
	_, err = authz.AuthorizeEnvironment(ctx, userA, env1, PermEnvironmentRead)
	if err == nil || errors.Is(err, ErrForbidden) || !errors.Is(err, dbErr) {
		t.Fatalf("expected distinguishable persistence error, got %v", err)
	}
}
