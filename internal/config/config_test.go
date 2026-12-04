package config

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func mapLookup(values map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := values[k]
		return v, ok
	}
}

func TestLoadControlPlane_ValidAndDefaults(t *testing.T) {
	cfg, err := LoadControlPlane(mapLookup(map[string]string{
		"AEGIS_DATABASE_URL": "postgres://aegis_app:supersecret@127.0.0.1:5432/aegis?sslmode=disable",
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.Env != "development" {
		t.Errorf("Env = %q, want development", cfg.Env)
	}
	if cfg.HTTPAddr != "127.0.0.1:8080" {
		t.Errorf("HTTPAddr = %q, want 127.0.0.1:8080", cfg.HTTPAddr)
	}
	if cfg.LogLevel != slog.LevelInfo {
		t.Errorf("LogLevel = %v, want INFO", cfg.LogLevel)
	}
	if cfg.ShutdownTimeout != 10*time.Second {
		t.Errorf("ShutdownTimeout = %v, want 10s", cfg.ShutdownTimeout)
	}
	if cfg.Version != "0.1.0-dev" {
		t.Errorf("Version = %q, want 0.1.0-dev", cfg.Version)
	}
	if cfg.DBMaxOpenConns != 10 || cfg.DBMaxIdleConns != 5 {
		t.Errorf("pool sizes = (%d, %d), want (10, 5)", cfg.DBMaxOpenConns, cfg.DBMaxIdleConns)
	}
}

func TestLoadControlPlane_ValidationErrors(t *testing.T) {
	tests := []struct {
		name    string
		env     map[string]string
		wantSub string
	}{
		{
			name:    "missing database url",
			env:     map[string]string{},
			wantSub: "AEGIS_DATABASE_URL is required",
		},
		{
			name: "reject migration owner role aegis",
			env: map[string]string{
				"AEGIS_DATABASE_URL": "postgres://aegis:secret@127.0.0.1:5432/aegis?sslmode=disable",
			},
			wantSub: "must not connect as migration owner",
		},
		{
			name: "reject unknown username",
			env: map[string]string{
				"AEGIS_DATABASE_URL": "postgres://postgres:secret@127.0.0.1:5432/aegis",
			},
			wantSub: `runtime must connect as "aegis_app"`,
		},
		{
			name: "invalid env",
			env: map[string]string{
				"AEGIS_ENV":          "localdev",
				"AEGIS_DATABASE_URL": "postgres://aegis_app:secret@127.0.0.1:5432/aegis",
			},
			wantSub: "AEGIS_ENV",
		},
		{
			name: "invalid http addr",
			env: map[string]string{
				"AEGIS_HTTP_ADDR":    "not-a-host-port",
				"AEGIS_DATABASE_URL": "postgres://aegis_app:secret@127.0.0.1:5432/aegis",
			},
			wantSub: "AEGIS_HTTP_ADDR",
		},
		{
			name: "reject non-loopback wildcard http addr",
			env: map[string]string{
				"AEGIS_HTTP_ADDR":    "0.0.0.0:8080",
				"AEGIS_DATABASE_URL": "postgres://aegis_app:secret@127.0.0.1:5432/aegis",
			},
			wantSub: "authentication and RBAC",
		},
		{
			name: "reject hostname http addr",
			env: map[string]string{
				"AEGIS_HTTP_ADDR":    "localhost:8080",
				"AEGIS_DATABASE_URL": "postgres://aegis_app:secret@127.0.0.1:5432/aegis",
			},
			wantSub: "authentication and RBAC",
		},
		{
			name: "reject lan http addr",
			env: map[string]string{
				"AEGIS_HTTP_ADDR":    "192.168.1.10:8080",
				"AEGIS_DATABASE_URL": "postgres://aegis_app:secret@127.0.0.1:5432/aegis",
			},
			wantSub: "authentication and RBAC",
		},
		{
			name: "invalid log level",
			env: map[string]string{
				"AEGIS_LOG_LEVEL":    "verbose",
				"AEGIS_DATABASE_URL": "postgres://aegis_app:secret@127.0.0.1:5432/aegis",
			},
			wantSub: "AEGIS_LOG_LEVEL",
		},
		{
			name: "invalid shutdown timeout",
			env: map[string]string{
				"AEGIS_SHUTDOWN_TIMEOUT": "-5s",
				"AEGIS_DATABASE_URL":     "postgres://aegis_app:secret@127.0.0.1:5432/aegis",
			},
			wantSub: "AEGIS_SHUTDOWN_TIMEOUT",
		},
		{
			name: "idle conns exceeds max open",
			env: map[string]string{
				"AEGIS_DATABASE_URL":      "postgres://aegis_app:secret@127.0.0.1:5432/aegis",
				"AEGIS_DB_MAX_OPEN_CONNS": "2",
				"AEGIS_DB_MAX_IDLE_CONNS": "4",
			},
			wantSub: "must not exceed AEGIS_DB_MAX_OPEN_CONNS",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadControlPlane(mapLookup(tc.env))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantSub)
			}
		})
	}
}

func TestSecretRedactionInLogs(t *testing.T) {
	const secret = "sUpErS3cr3tDbP@ssw0rd!"
	cfg, err := LoadControlPlane(mapLookup(map[string]string{
		"AEGIS_DATABASE_URL": "postgres://aegis_app:" + secret + "@127.0.0.1:5432/aegis?sslmode=disable",
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	logger.Info("startup", "config", cfg)

	logged := buf.String()
	if strings.Contains(logged, secret) {
		t.Fatalf("logged output leaked database password: %s", logged)
	}
	if !strings.Contains(logged, "aegis_app:REDACTED@") {
		t.Fatalf("expected REDACTED marker in logged database_url, got: %s", logged)
	}
}

func TestLoadScout(t *testing.T) {
	cfg, err := LoadScout(mapLookup(map[string]string{
		"AEGIS_SCOUT_AGENT_ID":        "01950f80-9a1b-7c2d-8e3f-123456789abc",
		"AEGIS_SCOUT_ENV_ID":          "01950f80-9a1b-7c2d-8e3f-abcdefabcdef",
		"AEGIS_SCOUT_CONTROLLER_ADDR": "127.0.0.1:9090",
	}), func() (string, error) {
		return "linux-host-01", nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Hostname != "linux-host-01" {
		t.Errorf("Hostname = %q, want linux-host-01", cfg.Hostname)
	}

	if _, err := LoadScout(mapLookup(map[string]string{}), func() (string, error) {
		return "host", nil
	}); err == nil {
		t.Fatal("expected error for missing required scout variables")
	}
}

func TestValidateHTTPBindAddr(t *testing.T) {
	accepted := []string{
		"127.0.0.1:8080",
		"127.0.0.1:18080",
		"[::1]:8080",
	}
	for _, addr := range accepted {
		t.Run("accept_"+addr, func(t *testing.T) {
			if err := ValidateHTTPBindAddr(addr); err != nil {
				t.Fatalf("ValidateHTTPBindAddr(%q) unexpected error: %v", addr, err)
			}
		})
	}

	rejected := []struct {
		addr    string
		wantSub string
	}{
		{"0.0.0.0:8080", "authentication and RBAC"},
		{"[::]:8080", "authentication and RBAC"},
		{":8080", "authentication and RBAC"},
		{"192.168.1.10:8080", "authentication and RBAC"},
		{"8.8.8.8:8080", "authentication and RBAC"},
		{"localhost:8080", "authentication and RBAC"},
		{"[::1%lo]:8080", "authentication and RBAC"},
		{"not-a-host-port", "invalid host:port"},
		{"127.0.0.1", "invalid host:port"},
		{"127.0.0.1:0", "invalid port"},
		{"127.0.0.1:70000", "invalid port"},
		{"127.0.0.1:abc", "invalid port"},
	}
	for _, tc := range rejected {
		t.Run("reject_"+tc.addr, func(t *testing.T) {
			err := ValidateHTTPBindAddr(tc.addr)
			if err == nil {
				t.Fatalf("ValidateHTTPBindAddr(%q) expected error, got nil", tc.addr)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("ValidateHTTPBindAddr(%q) error = %q, want substring %q", tc.addr, err.Error(), tc.wantSub)
			}
		})
	}
}
