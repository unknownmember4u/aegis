package auth

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/unknownmember4u/aegis/internal/store"
)

// Permission identifies an explicit, fail-closed capability evaluated within an environment.
type Permission string

// OrgPermission identifies an explicit, fail-closed organization-level capability.
type OrgPermission string

const (
	// Environment read-only permissions (viewer+).
	PermEnvironmentRead Permission = "environment:read"
	PermAuditRead       Permission = "audit:read"

	// Operational execution permissions (operator, admin).
	PermActionPropose Permission = "action:propose"
	PermActionExecute Permission = "action:execute"

	// Governance approval permission (approver, admin).
	PermActionApprove Permission = "action:approve"

	// Environment administration permissions (admin only).
	PermEnvironmentAdmin Permission = "environment:admin"
	PermMembershipManage Permission = "membership:manage"

	// Organization-level permissions (org_admin only; never granted by environment roles).
	PermOrgEnvironmentCreate OrgPermission = "organization:environment:create"
	PermOrgUserProvision     OrgPermission = "organization:user:provision"
	PermOrgAuditVerify       OrgPermission = "organization:audit:verify"
	PermOrgUserManageRoles   OrgPermission = "organization:user:manage_roles"
)

// ErrForbidden indicates the authenticated principal lacks the required permission.
var ErrForbidden = errors.New("forbidden: insufficient permissions")

var validPermissions = map[Permission]struct{}{
	PermEnvironmentRead:  {},
	PermAuditRead:        {},
	PermActionPropose:    {},
	PermActionExecute:    {},
	PermActionApprove:    {},
	PermEnvironmentAdmin: {},
	PermMembershipManage: {},
}

var validOrgPermissions = map[OrgPermission]struct{}{
	PermOrgEnvironmentCreate: {},
	PermOrgUserProvision:     {},
	PermOrgAuditVerify:       {},
	PermOrgUserManageRoles:   {},
}

var rolePermissions = map[string]map[Permission]bool{
	store.RoleViewer: {
		PermEnvironmentRead: true,
		PermAuditRead:       true,
	},
	store.RoleOperator: {
		PermEnvironmentRead: true,
		PermAuditRead:       true,
		PermActionPropose:   true,
		PermActionExecute:   true,
	},
	store.RoleApprover: {
		PermEnvironmentRead: true,
		PermAuditRead:       true,
		PermActionApprove:   true,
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

var orgRolePermissions = map[string]map[OrgPermission]bool{
	store.OrgRoleMember: {},
	store.OrgRoleAdmin: {
		PermOrgEnvironmentCreate: true,
		PermOrgUserProvision:     true,
		PermOrgAuditVerify:       true,
		PermOrgUserManageRoles:   true,
	},
}

// AllPermissions returns every known environment-scoped RBAC permission in deterministic order.
func AllPermissions() []Permission {
	return []Permission{
		PermEnvironmentRead,
		PermAuditRead,
		PermActionPropose,
		PermActionExecute,
		PermActionApprove,
		PermEnvironmentAdmin,
		PermMembershipManage,
	}
}

// AllOrgPermissions returns every known organization-level RBAC permission in deterministic order.
func AllOrgPermissions() []OrgPermission {
	return []OrgPermission{
		PermOrgEnvironmentCreate,
		PermOrgUserProvision,
		PermOrgAuditVerify,
		PermOrgUserManageRoles,
	}
}

// IsValidPermission reports whether perm is a known environment-scoped RBAC permission.
func IsValidPermission(perm Permission) bool {
	_, ok := validPermissions[perm]
	return ok
}

// IsValidOrgPermission reports whether perm is a known organization-level RBAC permission.
func IsValidOrgPermission(perm OrgPermission) bool {
	_, ok := validOrgPermissions[perm]
	return ok
}

// RoleHasPermission evaluates whether an environment role explicitly grants perm.
// Unknown roles and unknown permissions always fail closed (false).
func RoleHasPermission(role string, perm Permission) bool {
	if !store.IsValidRole(role) || !IsValidPermission(perm) {
		return false
	}
	perms, ok := rolePermissions[role]
	if !ok {
		return false
	}
	return perms[perm]
}

// OrgRoleHasPermission evaluates whether an organization role explicitly grants perm.
// Unknown roles and unknown permissions always fail closed (false).
func OrgRoleHasPermission(orgRole string, perm OrgPermission) bool {
	if !store.IsValidOrgRole(orgRole) || !IsValidOrgPermission(perm) {
		return false
	}
	perms, ok := orgRolePermissions[orgRole]
	if !ok {
		return false
	}
	return perms[perm]
}

// Authorizer enforces environment-scoped and organization-level RBAC checks.
type Authorizer struct {
	store store.RBACStore
}

// NewAuthorizer constructs an Authorizer backed by st.
func NewAuthorizer(st store.RBACStore) (*Authorizer, error) {
	if st == nil {
		return nil, errors.New("authorizer requires non-nil RBACStore")
	}
	return &Authorizer{store: st}, nil
}

// AuthorizeEnvironment verifies that userID holds a membership in the exact target
// environmentID whose role grants perm, and that the environment is active.
// Neither global org roles nor memberships in other environments are inherited.
func (a *Authorizer) AuthorizeEnvironment(ctx context.Context, userID, environmentID uuid.UUID, perm Permission) (store.EnvironmentMembership, error) {
	if userID == uuid.Nil || environmentID == uuid.Nil || !IsValidPermission(perm) {
		return store.EnvironmentMembership{}, ErrForbidden
	}

	membership, err := a.store.GetEnvironmentMembership(ctx, userID, environmentID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return store.EnvironmentMembership{}, ErrForbidden
		}
		return store.EnvironmentMembership{}, fmt.Errorf("lookup environment membership: %w", err)
	}

	if membership.EnvironmentStatus != "active" {
		return store.EnvironmentMembership{}, ErrForbidden
	}
	if !RoleHasPermission(membership.Role, perm) {
		return store.EnvironmentMembership{}, ErrForbidden
	}
	return membership, nil
}

// AuthorizeOrg verifies that an active user holds an organization role granting perm.
// Environment-level memberships never satisfy organization-level permissions.
func (a *Authorizer) AuthorizeOrg(ctx context.Context, user store.User, perm OrgPermission) error {
	if user.ID == uuid.Nil || user.Status != store.UserStatusActive || !IsValidOrgPermission(perm) {
		return ErrForbidden
	}
	if !OrgRoleHasPermission(user.OrgRole, perm) {
		return ErrForbidden
	}
	return nil
}
