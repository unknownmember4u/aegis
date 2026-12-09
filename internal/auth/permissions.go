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

const (
	// Read-only permissions (viewer+).
	PermEnvironmentRead Permission = "environment:read"
	PermAuditRead       Permission = "audit:read"
	PermAuditVerify     Permission = "audit:verify"

	// Operational execution permissions (operator, admin).
	PermActionPropose Permission = "action:propose"
	PermActionExecute Permission = "action:execute"

	// Governance approval permission (approver, admin).
	PermActionApprove Permission = "action:approve"

	// Environment administration permissions (admin only).
	PermEnvironmentAdmin Permission = "environment:admin"
	PermMembershipManage Permission = "membership:manage"
	PermUserProvision    Permission = "user:provision"
	PermEnrolmentManage  Permission = "enrolment:manage"
)

// ErrForbidden indicates the authenticated principal lacks the required permission
// in the requested environment.
var ErrForbidden = errors.New("forbidden: insufficient permissions for target environment")

var validPermissions = map[Permission]struct{}{
	PermEnvironmentRead:  {},
	PermAuditRead:        {},
	PermAuditVerify:      {},
	PermActionPropose:    {},
	PermActionExecute:    {},
	PermActionApprove:    {},
	PermEnvironmentAdmin: {},
	PermMembershipManage: {},
	PermUserProvision:    {},
	PermEnrolmentManage:  {},
}

var rolePermissions = map[string]map[Permission]bool{
	store.RoleViewer: {
		PermEnvironmentRead: true,
		PermAuditRead:       true,
		PermAuditVerify:     true,
	},
	store.RoleOperator: {
		PermEnvironmentRead: true,
		PermAuditRead:       true,
		PermAuditVerify:     true,
		PermActionPropose:   true,
		PermActionExecute:   true,
	},
	store.RoleApprover: {
		PermEnvironmentRead: true,
		PermAuditRead:       true,
		PermAuditVerify:     true,
		PermActionApprove:   true,
	},
	store.RoleAdmin: {
		PermEnvironmentRead:  true,
		PermAuditRead:        true,
		PermAuditVerify:      true,
		PermActionPropose:    true,
		PermActionExecute:    true,
		PermActionApprove:    true,
		PermEnvironmentAdmin: true,
		PermMembershipManage: true,
		PermUserProvision:    true,
		PermEnrolmentManage:  true,
	},
}

// AllPermissions returns every known RBAC permission in deterministic order.
func AllPermissions() []Permission {
	return []Permission{
		PermEnvironmentRead,
		PermAuditRead,
		PermAuditVerify,
		PermActionPropose,
		PermActionExecute,
		PermActionApprove,
		PermEnvironmentAdmin,
		PermMembershipManage,
		PermUserProvision,
		PermEnrolmentManage,
	}
}

// IsValidPermission reports whether perm is a known RBAC permission.
func IsValidPermission(perm Permission) bool {
	_, ok := validPermissions[perm]
	return ok
}

// RoleHasPermission evaluates whether role explicitly grants perm.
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

// Authorizer enforces environment-scoped RBAC checks against store.RBACStore.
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
// No global role inheritance across environments is permitted.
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
