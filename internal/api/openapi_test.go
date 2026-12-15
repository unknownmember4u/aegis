package api

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestOpenAPIContractValid(t *testing.T) {
	specPath := filepath.Join("..", "..", "api", "openapi.yaml")
	raw, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatalf("read openapi.yaml: %v", err)
	}

	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse openapi.yaml: %v", err)
	}

	if ver, _ := doc["openapi"].(string); !strings.HasPrefix(ver, "3.1.") {
		t.Fatalf("openapi version = %q, want 3.1.x", ver)
	}

	paths, ok := doc["paths"].(map[string]any)
	if !ok {
		t.Fatal("missing paths map in openapi.yaml")
	}

	expectedPaths := map[string][]string{
		"/health/live":                                      {"get"},
		"/health/ready":                                     {"get"},
		"/api/v1/auth/csrf":                                 {"get"},
		"/api/v1/auth/bootstrap":                            {"post"},
		"/api/v1/auth/login":                                {"post"},
		"/api/v1/auth/logout":                               {"post"},
		"/api/v1/auth/me":                                   {"get"},
		"/api/v1/version":                                   {"get"},
		"/api/v1/users":                                     {"post"},
		"/api/v1/users/{user_id}/org-role":                  {"put"},
		"/api/v1/environments":                              {"get", "post"},
		"/api/v1/environments/{environment_id}":             {"get"},
		"/api/v1/environments/{environment_id}/memberships": {"get"},
		"/api/v1/environments/{environment_id}/memberships/{user_id}": {"get", "put", "delete"},
		"/api/v1/audit":        {"get"},
		"/api/v1/audit/verify": {"get"},
	}

	for path, methods := range expectedPaths {
		rawItem, exists := paths[path]
		if !exists {
			t.Fatalf("missing OpenAPI path %s", path)
		}
		item, ok := rawItem.(map[string]any)
		if !ok {
			t.Fatalf("path %s is not a map", path)
		}
		for _, m := range methods {
			rawOp, ok := item[m]
			if !ok {
				t.Fatalf("path %s missing method %s", path, m)
			}
			op, _ := rawOp.(map[string]any)
			if devOnly, hasDevOnly := op["x-development-only"]; hasDevOnly && devOnly == true {
				t.Fatalf("path %s %s still marked x-development-only", path, m)
			}
		}
	}

	components, ok := doc["components"].(map[string]any)
	if !ok {
		t.Fatal("missing components section")
	}
	schemas, ok := components["schemas"].(map[string]any)
	if !ok || len(schemas) == 0 {
		t.Fatal("missing component schemas")
	}
	params, _ := components["parameters"].(map[string]any)
	secSchemes, ok := components["securitySchemes"].(map[string]any)
	if !ok {
		t.Fatal("missing securitySchemes documentation")
	}
	if _, hasBearer := secSchemes["bearerAuth"]; hasBearer {
		t.Fatal("openapi.yaml must not claim bearerAuth when only cookie auth is implemented")
	}
	for _, requiredScheme := range []string{"sessionCookie", "csrfCookie", "csrfHeader"} {
		if _, exists := secSchemes[requiredScheme]; !exists {
			t.Fatalf("missing required securityScheme %q", requiredScheme)
		}
	}

	verifyRefs(t, doc, schemas, params)
}

func verifyRefs(t *testing.T, node any, schemas, params map[string]any) {
	t.Helper()
	switch v := node.(type) {
	case map[string]any:
		if ref, ok := v["$ref"].(string); ok {
			switch {
			case strings.HasPrefix(ref, "#/components/schemas/"):
				name := strings.TrimPrefix(ref, "#/components/schemas/")
				if _, exists := schemas[name]; !exists {
					t.Fatalf("broken schema $ref: %s", ref)
				}
			case strings.HasPrefix(ref, "#/components/parameters/"):
				name := strings.TrimPrefix(ref, "#/components/parameters/")
				if _, exists := params[name]; !exists {
					t.Fatalf("broken parameter $ref: %s", ref)
				}
			default:
				t.Fatalf("unsupported $ref target: %s", ref)
			}
		}
		for _, child := range v {
			verifyRefs(t, child, schemas, params)
		}
	case []any:
		for _, child := range v {
			verifyRefs(t, child, schemas, params)
		}
	}
}
