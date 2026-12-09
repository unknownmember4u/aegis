package config

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/unknownmember4u/aegis/internal/auth"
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

func TestLoadControlPlane_AuthAndRateLimitConfig(t *testing.T) {
	cfg, err := LoadControlPlane(mapLookup(map[string]string{
		"AEGIS_DATABASE_URL": "postgres://aegis_app:secret@127.0.0.1:5432/aegis",
	}))
	if err != nil {
		t.Fatalf("unexpected default error: %v", err)
	}
	if cfg.AuthSessionTTL != auth.DefaultSessionTTL {
		t.Errorf("AuthSessionTTL = %v, want %v", cfg.AuthSessionTTL, auth.DefaultSessionTTL)
	}
	if cfg.AuthCookieSecure {
		t.Error("AuthCookieSecure in development should default to false")
	}
	if cfg.AuthRateLimit != auth.DefaultRateLimiterConfig() {
		t.Errorf("AuthRateLimit = %+v, want defaults %+v", cfg.AuthRateLimit, auth.DefaultRateLimiterConfig())
	}
	if len(cfg.TrustedOrigins) != 1 || cfg.TrustedOrigins[0] != "http://127.0.0.1:8080" {
		t.Errorf("TrustedOrigins default = %v, want [http://127.0.0.1:8080]", cfg.TrustedOrigins)
	}

	prodCfg, err := LoadControlPlane(mapLookup(map[string]string{
		"AEGIS_ENV":                          "production",
		"AEGIS_DATABASE_URL":                 "postgres://aegis_app:secret@127.0.0.1:5432/aegis",
		"AEGIS_TRUSTED_ORIGINS":              "https://console.aegis.example, https://ops.aegis.example:8443",
		"AEGIS_AUTH_SESSION_TTL":             "4h",
		"AEGIS_AUTH_RATE_LIMIT_IP_MAX":       "30",
		"AEGIS_AUTH_RATE_LIMIT_IP_WINDOW":    "2m",
		"AEGIS_AUTH_RATE_LIMIT_EMAIL_MAX":    "3",
		"AEGIS_AUTH_RATE_LIMIT_EMAIL_WINDOW": "10m",
		"AEGIS_AUTH_RATE_LIMIT_MAX_ENTRIES":  "5000",
	}))
	if err != nil {
		t.Fatalf("unexpected production config error: %v", err)
	}
	if !prodCfg.AuthCookieSecure {
		t.Error("AuthCookieSecure in production must default to true")
	}
	if prodCfg.AuthArgon2MaxConcurrent != auth.DefaultArgon2MaxConcurrent {
		t.Errorf("AuthArgon2MaxConcurrent = %d, want %d", prodCfg.AuthArgon2MaxConcurrent, auth.DefaultArgon2MaxConcurrent)
	}
	if prodCfg.AuthSessionTTL != 4*time.Hour || prodCfg.AuthRateLimit.IPMaxAttempts != 30 || prodCfg.AuthRateLimit.EmailMaxAttempts != 3 || prodCfg.AuthRateLimit.MaxEntries != 5000 {
		t.Fatalf("unexpected parsed auth config: %+v", prodCfg)
	}
	if len(prodCfg.TrustedOrigins) != 2 || prodCfg.TrustedOrigins[0] != "https://console.aegis.example" || prodCfg.TrustedOrigins[1] != "https://ops.aegis.example:8443" {
		t.Fatalf("unexpected TrustedOrigins: %v", prodCfg.TrustedOrigins)
	}

	invalidCases := []struct {
		name    string
		env     map[string]string
		wantSub string
	}{
		{
			name: "insecure cookie rejected in production",
			env: map[string]string{
				"AEGIS_ENV":                "production",
				"AEGIS_DATABASE_URL":       "postgres://aegis_app:secret@127.0.0.1:5432/aegis",
				"AEGIS_TRUSTED_ORIGINS":    "https://console.aegis.example",
				"AEGIS_AUTH_COOKIE_SECURE": "false",
			},
			wantSub: "AEGIS_AUTH_COOKIE_SECURE must be true in production",
		},
		{
			name: "missing trusted origins in production",
			env: map[string]string{
				"AEGIS_ENV":          "production",
				"AEGIS_DATABASE_URL": "postgres://aegis_app:secret@127.0.0.1:5432/aegis",
			},
			wantSub: "AEGIS_TRUSTED_ORIGINS",
		},
		{
			name: "http trusted origin rejected in staging",
			env: map[string]string{
				"AEGIS_ENV":             "staging",
				"AEGIS_DATABASE_URL":    "postgres://aegis_app:secret@127.0.0.1:5432/aegis",
				"AEGIS_TRUSTED_ORIGINS": "http://staging.aegis.example",
			},
			wantSub: "must use https scheme",
		},
		{
			name: "non-loopback trusted origin rejected in development",
			env: map[string]string{
				"AEGIS_ENV":             "development",
				"AEGIS_DATABASE_URL":    "postgres://aegis_app:secret@127.0.0.1:5432/aegis",
				"AEGIS_TRUSTED_ORIGINS": "http://192.168.1.50:8080",
			},
			wantSub: "must be loopback-only",
		},
		{
			name: "origin with path rejected",
			env: map[string]string{
				"AEGIS_ENV":             "development",
				"AEGIS_DATABASE_URL":    "postgres://aegis_app:secret@127.0.0.1:5432/aegis",
				"AEGIS_TRUSTED_ORIGINS": "http://127.0.0.1:3000/app",
			},
			wantSub: "must not contain userinfo, path, query, or fragment",
		},
		{
			name: "session ttl too short",
			env: map[string]string{
				"AEGIS_DATABASE_URL":     "postgres://aegis_app:secret@127.0.0.1:5432/aegis",
				"AEGIS_AUTH_SESSION_TTL": "10s",
			},
			wantSub: "AEGIS_AUTH_SESSION_TTL",
		},
		{
			name: "argon2 concurrency out of bounds",
			env: map[string]string{
				"AEGIS_DATABASE_URL":               "postgres://aegis_app:secret@127.0.0.1:5432/aegis",
				"AEGIS_AUTH_ARGON2_MAX_CONCURRENT": "99",
			},
			wantSub: "AEGIS_AUTH_ARGON2_MAX_CONCURRENT",
		},
		{
			name: "rate limit ip window sub-second rejected",
			env: map[string]string{
				"AEGIS_DATABASE_URL":              "postgres://aegis_app:secret@127.0.0.1:5432/aegis",
				"AEGIS_AUTH_RATE_LIMIT_IP_WINDOW": "100ms",
			},
			wantSub: "ip window",
		},
		{
			name: "rate limit max entries below minimum",
			env: map[string]string{
				"AEGIS_DATABASE_URL":                "postgres://aegis_app:secret@127.0.0.1:5432/aegis",
				"AEGIS_AUTH_RATE_LIMIT_MAX_ENTRIES": "10",
			},
			wantSub: "AEGIS_AUTH_RATE_LIMIT_MAX_ENTRIES",
		},
		{
			name: "rate limit email max invalid",
			env: map[string]string{
				"AEGIS_DATABASE_URL":              "postgres://aegis_app:secret@127.0.0.1:5432/aegis",
				"AEGIS_AUTH_RATE_LIMIT_EMAIL_MAX": "0",
			},
			wantSub: "AEGIS_AUTH_RATE_LIMIT_EMAIL_MAX",
		},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadControlPlane(mapLookup(tc.env))
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("expected error containing %q, got %v", tc.wantSub, err)
			}
		})
	}
}
