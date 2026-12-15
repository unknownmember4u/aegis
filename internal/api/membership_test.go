package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/unknownmember4u/aegis/internal/auth"
	"github.com/unknownmember4u/aegis/internal/store"
)

func doCSRFJSONRequest(h http.Handler, method, path, body string, sessCookie, csrfCookie *http.Cookie, csrfToken string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Origin", testTrustedOrigin)
	if csrfToken != "" {
		req.Header.Set(csrfHeaderName, csrfToken)
	}
	if csrfCookie != nil {
		req.AddCookie(csrfCookie)
	}
	if sessCookie != nil {
		req.AddCookie(sessCookie)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestMembershipEndpointsRBACAndLifecycle(t *testing.T) {
	st := newStubStore()
	envA := store.Environment{ID: uuid.New(), Name: "EnvA", Slug: "env-a", Status: "active"}
	envB := store.Environment{ID: uuid.New(), Name: "EnvB", Slug: "env-b", Status: "active"}
	st.mu.Lock()
	st.envs = append(st.envs, envA, envB)
	st.mu.Unlock()

	envAAdmin, envAAdminCookie := seedUserWithSession(t, st, store.OrgRoleMember, store.RoleAdmin, envA)
	_, envAViewerCookie := seedUserWithSession(t, st, store.OrgRoleMember, store.RoleViewer, envA)
	_, envAOperatorCookie := seedUserWithSession(t, st, store.OrgRoleMember, store.RoleOperator, envA)
	_, envAApproverCookie := seedUserWithSession(t, st, store.OrgRoleMember, store.RoleApprover, envA)
	_, envBAdminCookie := seedUserWithSession(t, st, store.OrgRoleMember, store.RoleAdmin, envB)
	_, orgAdminNoMembershipCookie := seedUserWithSession(t, st, store.OrgRoleAdmin, "", store.Environment{})

	hasher, err := auth.NewPasswordHasher(testArgon2Params, 1)
	if err != nil {
		t.Fatalf("NewPasswordHasher: %v", err)
	}
	pwHash, _ := hasher.Hash(context.Background(), "target-user-secret-pass")
	targetUser, err := st.CreateUser(context.Background(), store.CreateUserInput{
		Email:        "target-member@example.com",
		PasswordHash: pwHash,
		Status:       store.UserStatusActive,
	})
	if err != nil {
		t.Fatalf("CreateUser target: %v", err)
	}
	disabledUser, err := st.CreateUser(context.Background(), store.CreateUserInput{
		Email:        "disabled-member@example.com",
		PasswordHash: pwHash,
		Status:       store.UserStatusDisabled,
	})
	if err != nil {
		t.Fatalf("CreateUser disabled: %v", err)
	}

	h := newTestHandler(t, st, nil, nil)
	csrfCookie, csrfToken := fetchCSRF(t, h)

	t.Run("non-admin roles and non-member org_admin are denied across membership endpoints", func(t *testing.T) {
		nonManagers := []struct {
			name   string
			cookie *http.Cookie
		}{
			{"viewer", envAViewerCookie},
			{"operator", envAOperatorCookie},
			{"approver", envAApproverCookie},
			{"other_env_admin", envBAdminCookie},
			{"org_admin_without_env_membership", orgAdminNoMembershipCookie},
		}

		for _, tc := range nonManagers {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/environments/"+envA.ID.String()+"/memberships", nil)
			req.AddCookie(tc.cookie)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s GET memberships = %d, want 403", tc.name, rec.Code)
			}

			// Must fail with 403 even if target user_id does not exist (avoid leaking existence).
			req = httptest.NewRequest(http.MethodGet, "/api/v1/environments/"+envA.ID.String()+"/memberships/"+uuid.NewString(), nil)
			req.AddCookie(tc.cookie)
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s GET single nonexistent user = %d, want 403", tc.name, rec.Code)
			}

			rec = doCSRFJSONRequest(h, http.MethodPut, "/api/v1/environments/"+envA.ID.String()+"/memberships/"+targetUser.ID.String(), `{"role":"viewer"}`, tc.cookie, csrfCookie, csrfToken)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s PUT membership = %d, want 403", tc.name, rec.Code)
			}

			rec = doCSRFJSONRequest(h, http.MethodDelete, "/api/v1/environments/"+envA.ID.String()+"/memberships/"+envAAdmin.ID.String(), "", tc.cookie, csrfCookie, csrfToken)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s DELETE membership = %d, want 403", tc.name, rec.Code)
			}
		}

		// Verify authorization.denied audit events were emitted.
		st.mu.Lock()
		deniedCount := 0
		for _, entry := range st.auditEntries {
			if entry.EventType == "authorization.denied" {
				deniedCount++
			}
		}
		st.mu.Unlock()
		if deniedCount < len(nonManagers)*4 {
			t.Fatalf("authorization.denied audit count = %d, want at least %d", deniedCount, len(nonManagers)*4)
		}
	})

	t.Run("csrf required on state-changing membership endpoints", func(t *testing.T) {
		rec := doCSRFJSONRequest(h, http.MethodPut, "/api/v1/environments/"+envA.ID.String()+"/memberships/"+targetUser.ID.String(), `{"role":"viewer"}`, envAAdminCookie, nil, "")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("missing CSRF on PUT membership = %d, want 403", rec.Code)
		}
	})

	t.Run("env admin lists, assigns, updates, retrieves, and deletes memberships with audit trail", func(t *testing.T) {
		// Reject invalid role
		rec := doCSRFJSONRequest(h, http.MethodPut, "/api/v1/environments/"+envA.ID.String()+"/memberships/"+targetUser.ID.String(), `{"role":"superadmin"}`, envAAdminCookie, csrfCookie, csrfToken)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid role PUT = %d, want 400", rec.Code)
		}

		// Reject disabled user
		rec = doCSRFJSONRequest(h, http.MethodPut, "/api/v1/environments/"+envA.ID.String()+"/memberships/"+disabledUser.ID.String(), `{"role":"viewer"}`, envAAdminCookie, csrfCookie, csrfToken)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("disabled target user PUT = %d, want 400", rec.Code)
		}

		// Unknown user returns 404 to authorized env admin
		rec = doCSRFJSONRequest(h, http.MethodPut, "/api/v1/environments/"+envA.ID.String()+"/memberships/"+uuid.NewString(), `{"role":"viewer"}`, envAAdminCookie, csrfCookie, csrfToken)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("unknown target user PUT = %d, want 404", rec.Code)
		}

		// Assign operator role -> membership.created
		rec = doCSRFJSONRequest(h, http.MethodPut, "/api/v1/environments/"+envA.ID.String()+"/memberships/"+targetUser.ID.String(), `{"role":"operator"}`, envAAdminCookie, csrfCookie, csrfToken)
		if rec.Code != http.StatusOK {
			t.Fatalf("assign operator PUT = %d, want 200: %s", rec.Code, rec.Body.String())
		}

		// Update to approver -> membership.role_changed
		rec = doCSRFJSONRequest(h, http.MethodPut, "/api/v1/environments/"+envA.ID.String()+"/memberships/"+targetUser.ID.String(), `{"role":"approver"}`, envAAdminCookie, csrfCookie, csrfToken)
		if rec.Code != http.StatusOK {
			t.Fatalf("update approver PUT = %d, want 200: %s", rec.Code, rec.Body.String())
		}

		// Get single membership
		req := httptest.NewRequest(http.MethodGet, "/api/v1/environments/"+envA.ID.String()+"/memberships/"+targetUser.ID.String(), nil)
		req.AddCookie(envAAdminCookie)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET single membership = %d, want 200: %s", rec.Code, rec.Body.String())
		}
		var detail store.EnvironmentMembershipDetail
		if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
			t.Fatalf("unmarshal detail: %v", err)
		}
		if detail.Role != store.RoleApprover || detail.Email != targetUser.Email {
			t.Fatalf("unexpected membership detail: %+v", detail)
		}

		// List memberships with bounded pagination
		req = httptest.NewRequest(http.MethodGet, "/api/v1/environments/"+envA.ID.String()+"/memberships?limit=2&offset=0", nil)
		req.AddCookie(envAAdminCookie)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET memberships list = %d, want 200", rec.Code)
		}
		var listResp listResponse[store.EnvironmentMembershipDetail]
		if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
			t.Fatalf("unmarshal list: %v", err)
		}
		if listResp.Total != 5 || len(listResp.Items) != 2 {
			t.Fatalf("unexpected paginated list response: total=%d len=%d", listResp.Total, len(listResp.Items))
		}

		// Last admin protection on demotion and deletion
		rec = doCSRFJSONRequest(h, http.MethodPut, "/api/v1/environments/"+envA.ID.String()+"/memberships/"+envAAdmin.ID.String(), `{"role":"viewer"}`, envAAdminCookie, csrfCookie, csrfToken)
		if rec.Code != http.StatusConflict {
			t.Fatalf("demote last env admin = %d, want 409", rec.Code)
		}
		rec = doCSRFJSONRequest(h, http.MethodDelete, "/api/v1/environments/"+envA.ID.String()+"/memberships/"+envAAdmin.ID.String(), "", envAAdminCookie, csrfCookie, csrfToken)
		if rec.Code != http.StatusConflict {
			t.Fatalf("delete last env admin = %d, want 409", rec.Code)
		}

		// Delete non-last member -> membership.deleted
		rec = doCSRFJSONRequest(h, http.MethodDelete, "/api/v1/environments/"+envA.ID.String()+"/memberships/"+targetUser.ID.String(), "", envAAdminCookie, csrfCookie, csrfToken)
		if rec.Code != http.StatusOK {
			t.Fatalf("delete target membership = %d, want 200: %s", rec.Code, rec.Body.String())
		}

		// Verify membership.created, membership.role_changed, membership.deleted in audit entries
		seen := map[string]bool{}
		st.mu.Lock()
		for _, entry := range st.auditEntries {
			seen[entry.EventType] = true
		}
		st.mu.Unlock()
		for _, ev := range []string{"membership.created", "membership.role_changed", "membership.deleted"} {
			if !seen[ev] {
				t.Fatalf("expected audit event %q to be recorded", ev)
			}
		}
	})
}

func TestUserProvisioningAndOrgRoleEndpoints(t *testing.T) {
	st := newStubStore()
	envA := store.Environment{ID: uuid.New(), Name: "EnvA", Slug: "env-a", Status: "active"}
	orgAdmin, orgAdminCookie := seedUserWithSession(t, st, store.OrgRoleAdmin, "", store.Environment{})
	_, envAdminCookie := seedUserWithSession(t, st, store.OrgRoleMember, store.RoleAdmin, envA)

	h := newTestHandler(t, st, nil, nil)
	csrfCookie, csrfToken := fetchCSRF(t, h)

	// Environment-only admin cannot provision users -> 403
	rec := doCSRFJSONRequest(h, http.MethodPost, "/api/v1/users", `{"email":"newuser@example.com","password":"very-strong-user-pass"}`, envAdminCookie, csrfCookie, csrfToken)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("env admin POST /users = %d, want 403", rec.Code)
	}

	// org_admin cannot supply org_role on CreateUser (strict JSON unknown field rejection)
	rec = doCSRFJSONRequest(h, http.MethodPost, "/api/v1/users", `{"email":"escalate@example.com","password":"very-strong-user-pass","org_role":"org_admin"}`, orgAdminCookie, csrfCookie, csrfToken)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /users with org_role field = %d, want 400", rec.Code)
	}

	// org_admin provisions normal member cleanly
	rec = doCSRFJSONRequest(h, http.MethodPost, "/api/v1/users", `{"email":"NewUser@example.com","password":"very-strong-user-pass"}`, orgAdminCookie, csrfCookie, csrfToken)
	if rec.Code != http.StatusCreated {
		t.Fatalf("org_admin POST /users = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "password_hash") || strings.Contains(rec.Body.String(), "$argon2id$") {
		t.Fatalf("POST /users response leaked password hash: %s", rec.Body.String())
	}
	var created store.User
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created user: %v", err)
	}
	if created.OrgRole != store.OrgRoleMember || created.Email != "newuser@example.com" {
		t.Fatalf("unexpected created user: %+v", created)
	}

	// Duplicate email -> 409
	rec = doCSRFJSONRequest(h, http.MethodPost, "/api/v1/users", `{"email":"newuser@example.com","password":"very-strong-user-pass"}`, orgAdminCookie, csrfCookie, csrfToken)
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate POST /users = %d, want 409", rec.Code)
	}

	// Environment-only admin cannot change org_role -> 403
	rec = doCSRFJSONRequest(h, http.MethodPut, "/api/v1/users/"+created.ID.String()+"/org-role", `{"org_role":"org_admin"}`, envAdminCookie, csrfCookie, csrfToken)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("env admin PUT org-role = %d, want 403", rec.Code)
	}

	// Cannot demote the last active org_admin -> 409
	rec = doCSRFJSONRequest(h, http.MethodPut, "/api/v1/users/"+orgAdmin.ID.String()+"/org-role", `{"org_role":"member"}`, orgAdminCookie, csrfCookie, csrfToken)
	if rec.Code != http.StatusConflict {
		t.Fatalf("demote last org_admin = %d, want 409: %s", rec.Code, rec.Body.String())
	}

	// Invalid org_role -> 400
	rec = doCSRFJSONRequest(h, http.MethodPut, "/api/v1/users/"+created.ID.String()+"/org-role", `{"org_role":"admin"}`, orgAdminCookie, csrfCookie, csrfToken)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid org_role PUT = %d, want 400", rec.Code)
	}

	// Promote new user to org_admin -> 200, then original org_admin can be demoted
	rec = doCSRFJSONRequest(h, http.MethodPut, "/api/v1/users/"+created.ID.String()+"/org-role", `{"org_role":"org_admin"}`, orgAdminCookie, csrfCookie, csrfToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("promote org_admin PUT = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	rec = doCSRFJSONRequest(h, http.MethodPut, "/api/v1/users/"+orgAdmin.ID.String()+"/org-role", `{"org_role":"member"}`, orgAdminCookie, csrfCookie, csrfToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("demote original org_admin after second exists = %d, want 200: %s", rec.Code, rec.Body.String())
	}
}

func TestMandatoryAuthzDeniedAuditFailureFailsClosed(t *testing.T) {
	st := newStubStore()
	envA := store.Environment{ID: uuid.New(), Name: "EnvA", Slug: "env-a", Status: "active"}
	_, viewerCookie := seedUserWithSession(t, st, store.OrgRoleMember, store.RoleViewer, envA)
	h := newTestHandler(t, st, nil, nil)

	st.appendAuditErr = errors.New("audit subsystem unavailable")
	req := httptest.NewRequest(http.MethodGet, "/api/v1/environments/"+envA.ID.String()+"/memberships", nil)
	req.AddCookie(viewerCookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 fail-closed when authorization.denied audit fails, got %d: %s", rec.Code, rec.Body.String())
	}
}
