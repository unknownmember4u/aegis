package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/unknownmember4u/aegis/internal/auth"
	"github.com/unknownmember4u/aegis/internal/store"
)

type upsertMembershipRequestBody struct {
	Role string `json:"role"`
}

type createUserRequestBody struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	Status   string `json:"status,omitempty"`
}

type updateOrgRoleRequestBody struct {
	OrgRole string `json:"org_role"`
}

func (s *server) authorizeMembershipManage(w http.ResponseWriter, r *http.Request, route string) (auth.Principal, uuid.UUID, bool) {
	principal, ok := PrincipalFromContext(r.Context())
	if !ok || s.authorizer == nil || s.rbacStore == nil {
		s.writeError(w, r, http.StatusUnauthorized, "unauthenticated", "authentication required")
		return auth.Principal{}, uuid.Nil, false
	}

	envID, err := uuid.Parse(r.PathValue("environment_id"))
	if err != nil {
		s.writeError(w, r, http.StatusBadRequest, "invalid_uuid", "environment_id must be a valid UUID")
		return auth.Principal{}, uuid.Nil, false
	}

	if _, err := s.authorizer.AuthorizeEnvironment(r.Context(), principal.User.ID, envID, auth.PermMembershipManage); err != nil {
		if errors.Is(err, auth.ErrForbidden) {
			s.denyWithAudit(w, r, principal.User.ID, &envID, "environment", envID.String(), route, string(auth.PermMembershipManage), "insufficient permissions for target environment")
			return auth.Principal{}, uuid.Nil, false
		}
		s.handleStoreError(w, r, "authorize membership management", err)
		return auth.Principal{}, uuid.Nil, false
	}

	return principal, envID, true
}

func (s *server) handleListMemberships(w http.ResponseWriter, r *http.Request) {
	_, envID, ok := s.authorizeMembershipManage(w, r, "GET /api/v1/environments/{environment_id}/memberships")
	if !ok {
		return
	}

	limit, offset, err := parsePagination(r)
	if err != nil {
		s.writeError(w, r, http.StatusBadRequest, "invalid_pagination", err.Error())
		return
	}

	items, total, err := s.rbacStore.ListEnvironmentMemberships(r.Context(), envID, limit, offset)
	if err != nil {
		s.handleStoreError(w, r, "list environment memberships", err)
		return
	}

	writeJSON(w, http.StatusOK, listResponse[store.EnvironmentMembershipDetail]{
		Items:  items,
		Total:  total,
		Limit:  limit,
		Offset: offset,
	})
}

func (s *server) handleGetMembership(w http.ResponseWriter, r *http.Request) {
	_, envID, ok := s.authorizeMembershipManage(w, r, "GET /api/v1/environments/{environment_id}/memberships/{user_id}")
	if !ok {
		return
	}

	targetUserID, err := uuid.Parse(r.PathValue("user_id"))
	if err != nil {
		s.writeError(w, r, http.StatusBadRequest, "invalid_uuid", "user_id must be a valid UUID")
		return
	}

	detail, err := s.rbacStore.GetEnvironmentMembershipDetail(r.Context(), targetUserID, envID)
	if err != nil {
		s.handleStoreError(w, r, "get environment membership", err)
		return
	}

	writeJSON(w, http.StatusOK, detail)
}

func (s *server) handlePutMembership(w http.ResponseWriter, r *http.Request) {
	principal, envID, ok := s.authorizeMembershipManage(w, r, "PUT /api/v1/environments/{environment_id}/memberships/{user_id}")
	if !ok {
		return
	}
	if s.authStore == nil {
		s.writeError(w, r, http.StatusServiceUnavailable, "auth_unavailable", "authentication service is not configured")
		return
	}

	targetUserID, err := uuid.Parse(r.PathValue("user_id"))
	if err != nil {
		s.writeError(w, r, http.StatusBadRequest, "invalid_uuid", "user_id must be a valid UUID")
		return
	}

	var body upsertMembershipRequestBody
	if !s.decodeJSONBody(w, r, &body) {
		return
	}

	role := strings.TrimSpace(body.Role)
	if !store.IsValidRole(role) {
		s.writeError(w, r, http.StatusBadRequest, "invalid_input", "role must be one of viewer, operator, approver, admin")
		return
	}

	targetUser, err := s.authStore.GetUserByID(r.Context(), targetUserID)
	if err != nil {
		s.handleStoreError(w, r, "lookup target user", err)
		return
	}
	if targetUser.Status != store.UserStatusActive {
		s.writeError(w, r, http.StatusBadRequest, "invalid_input", "cannot assign environment membership to a disabled user")
		return
	}

	membership, err := s.rbacStore.UpsertEnvironmentMembership(r.Context(), store.UpsertMembershipInput{
		UserID:        targetUserID,
		EnvironmentID: envID,
		Role:          role,
		ActorUserID:   &principal.User.ID,
		CorrelationID: correlationUUID(r.Context()),
	})
	if err != nil {
		if errors.Is(err, store.ErrLastAdmin) {
			s.writeError(w, r, http.StatusConflict, "last_admin", "cannot demote the last administrator of an environment")
			return
		}
		s.handleStoreError(w, r, "upsert environment membership", err)
		return
	}

	writeJSON(w, http.StatusOK, membership)
}

func (s *server) handleDeleteMembership(w http.ResponseWriter, r *http.Request) {
	principal, envID, ok := s.authorizeMembershipManage(w, r, "DELETE /api/v1/environments/{environment_id}/memberships/{user_id}")
	if !ok {
		return
	}

	targetUserID, err := uuid.Parse(r.PathValue("user_id"))
	if err != nil {
		s.writeError(w, r, http.StatusBadRequest, "invalid_uuid", "user_id must be a valid UUID")
		return
	}

	if err := s.rbacStore.DeleteEnvironmentMembership(r.Context(), store.DeleteMembershipInput{
		UserID:        targetUserID,
		EnvironmentID: envID,
		ActorUserID:   &principal.User.ID,
		CorrelationID: correlationUUID(r.Context()),
	}); err != nil {
		if errors.Is(err, store.ErrLastAdmin) {
			s.writeError(w, r, http.StatusConflict, "last_admin", "cannot remove the last administrator of an environment")
			return
		}
		s.handleStoreError(w, r, "delete environment membership", err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"status": "deleted",
	})
}

func (s *server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	principal, ok := PrincipalFromContext(r.Context())
	if !ok || s.authorizer == nil {
		s.writeError(w, r, http.StatusUnauthorized, "unauthenticated", "authentication required")
		return
	}
	if s.authStore == nil || s.passwordHasher == nil {
		s.writeError(w, r, http.StatusServiceUnavailable, "auth_unavailable", "authentication service is not configured")
		return
	}

	if err := s.authorizer.AuthorizeOrg(r.Context(), principal.User, auth.PermOrgUserProvision); err != nil {
		if errors.Is(err, auth.ErrForbidden) {
			s.denyWithAudit(w, r, principal.User.ID, nil, "user", "", "POST /api/v1/users", string(auth.PermOrgUserProvision), "organization administrator role required")
			return
		}
		s.handleStoreError(w, r, "authorize user provisioning", err)
		return
	}

	var body createUserRequestBody
	if !s.decodeJSONBody(w, r, &body) {
		return
	}

	status := strings.TrimSpace(body.Status)
	if status == "" {
		status = store.UserStatusActive
	}
	if !store.IsValidUserStatus(status) {
		s.writeError(w, r, http.StatusBadRequest, "invalid_input", "status must be active or disabled")
		return
	}

	if err := auth.ValidatePasswordInput(body.Password); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "invalid_input", err.Error())
		return
	}

	pwHash, err := s.passwordHasher.Hash(r.Context(), body.Password)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrAuthBusy):
			w.Header().Set("Retry-After", "2")
			s.writeError(w, r, http.StatusServiceUnavailable, "auth_busy", "authentication service is temporarily busy")
		case errors.Is(err, auth.ErrPasswordInvalid):
			s.writeError(w, r, http.StatusBadRequest, "invalid_input", err.Error())
		default:
			s.logger.Error("provision user password hash failed", "request_id", RequestIDFromContext(r.Context()), "error", err.Error())
			s.writeError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
		}
		return
	}

	user, err := s.authStore.CreateUser(r.Context(), store.CreateUserInput{
		Email:         body.Email,
		PasswordHash:  pwHash,
		Status:        status,
		ActorUserID:   &principal.User.ID,
		CorrelationID: correlationUUID(r.Context()),
	})
	if err != nil {
		s.handleStoreError(w, r, "provision user", err)
		return
	}

	user.PasswordHash = ""
	writeJSON(w, http.StatusCreated, user)
}

func (s *server) handlePutUserOrgRole(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	principal, ok := PrincipalFromContext(r.Context())
	if !ok || s.authorizer == nil {
		s.writeError(w, r, http.StatusUnauthorized, "unauthenticated", "authentication required")
		return
	}
	if s.authStore == nil {
		s.writeError(w, r, http.StatusServiceUnavailable, "auth_unavailable", "authentication service is not configured")
		return
	}

	targetUserID, err := uuid.Parse(r.PathValue("user_id"))
	if err != nil {
		s.writeError(w, r, http.StatusBadRequest, "invalid_uuid", "user_id must be a valid UUID")
		return
	}

	if err := s.authorizer.AuthorizeOrg(r.Context(), principal.User, auth.PermOrgUserManageRoles); err != nil {
		if errors.Is(err, auth.ErrForbidden) {
			s.denyWithAudit(w, r, principal.User.ID, nil, "user", targetUserID.String(), "PUT /api/v1/users/{user_id}/org-role", string(auth.PermOrgUserManageRoles), "organization administrator role required")
			return
		}
		s.handleStoreError(w, r, "authorize org role update", err)
		return
	}

	var body updateOrgRoleRequestBody
	if !s.decodeJSONBody(w, r, &body) {
		return
	}

	orgRole := strings.TrimSpace(body.OrgRole)
	if !store.IsValidOrgRole(orgRole) {
		s.writeError(w, r, http.StatusBadRequest, "invalid_input", "org_role must be member or org_admin")
		return
	}

	user, err := s.authStore.UpdateUserOrgRole(r.Context(), store.UpdateUserOrgRoleInput{
		UserID:        targetUserID,
		OrgRole:       orgRole,
		ActorUserID:   &principal.User.ID,
		CorrelationID: correlationUUID(r.Context()),
	})
	if err != nil {
		if errors.Is(err, store.ErrLastOrgAdmin) {
			s.writeError(w, r, http.StatusConflict, "last_org_admin", "cannot demote the last active organization administrator")
			return
		}
		s.handleStoreError(w, r, "update user org_role", err)
		return
	}

	user.PasswordHash = ""
	writeJSON(w, http.StatusOK, user)
}
