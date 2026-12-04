package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAegisctlVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"version"}, func(k string) string {
		if k == "AEGIS_VERSION" {
			return "1.2.3-test"
		}
		return ""
	}, &stdout, &stderr)

	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "aegisctl 1.2.3-test") {
		t.Fatalf("unexpected version output: %q", stdout.String())
	}

	stdout.Reset()
	code = run([]string{"version", "--json"}, func(string) string { return "" }, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("json version exit code = %d", code)
	}
	var parsed map[string]string
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid json output: %v", err)
	}
	if parsed["version"] == "" || parsed["go_version"] == "" {
		t.Fatalf("missing fields in json output: %+v", parsed)
	}
}

func TestAegisctlHealth(t *testing.T) {
	healthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health/ready" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ready","database":"up"}`))
	}))
	defer healthy.Close()

	var stdout, stderr bytes.Buffer
	code := run([]string{"health", "--addr", healthy.URL}, func(string) string { return "" }, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("healthy exit code = %d, stderr = %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"ready"`) {
		t.Fatalf("unexpected health output: %s", stdout.String())
	}

	unhealthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"status":"not_ready","database":"down"}`))
	}))
	defer unhealthy.Close()

	stdout.Reset()
	code = run([]string{"health", "--addr", unhealthy.URL}, func(string) string { return "" }, &stdout, &stderr)
	if code == 0 {
		t.Fatal("expected non-zero exit code when control plane reports 503")
	}
}

func TestAegisctlUnknownCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"nope"}, func(string) string { return "" }, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
}
