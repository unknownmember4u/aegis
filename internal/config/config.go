package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/unknownmember4u/aegis/internal/auth"
)

const (
	defaultEnv              = "development"
	defaultHTTPAddr         = "127.0.0.1:8080"
	defaultLogLevel         = "info"
	defaultShutdownTimeout  = 10 * time.Second
	defaultVersion          = "0.1.0-dev"
	defaultDBMaxOpenConns   = 10
	defaultDBMaxIdleConns   = 5
	defaultDBConnLifetime   = 30 * time.Minute
	defaultHeartbeatPeriod  = 15 * time.Second
	runtimeDatabaseUsername = "aegis_app"
	ownerDatabaseUsername   = "aegis"
)

// ControlPlaneConfig holds validated runtime configuration for the control plane.
type ControlPlaneConfig struct {
	Env                     string
	HTTPAddr                string
	DatabaseURL             string
	LogLevel                slog.Level
	LogLevelName            string
	ShutdownTimeout         time.Duration
	Version                 string
	DBMaxOpenConns          int
	DBMaxIdleConns          int
	DBConnLifetime          time.Duration
	AuthSessionTTL          time.Duration
	AuthCookieSecure        bool
	AuthArgon2MaxConcurrent int
	AuthRateLimit           auth.RateLimiterConfig
	TrustedOrigins          []string
}

// LogValue redacts sensitive credentials when logged with slog.
func (c ControlPlaneConfig) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("env", c.Env),
		slog.String("http_addr", c.HTTPAddr),
		slog.String("database_url", RedactDatabaseURL(c.DatabaseURL)),
		slog.String("log_level", c.LogLevelName),
		slog.Duration("shutdown_timeout", c.ShutdownTimeout),
		slog.String("version", c.Version),
		slog.Int("db_max_open_conns", c.DBMaxOpenConns),
		slog.Int("db_max_idle_conns", c.DBMaxIdleConns),
		slog.Duration("db_conn_max_lifetime", c.DBConnLifetime),
		slog.Duration("auth_session_ttl", c.AuthSessionTTL),
		slog.Bool("auth_cookie_secure", c.AuthCookieSecure),
		slog.Int("auth_argon2_max_concurrent", c.AuthArgon2MaxConcurrent),
		slog.Int("auth_rate_limit_ip_max", c.AuthRateLimit.IPMaxAttempts),
		slog.Duration("auth_rate_limit_ip_window", c.AuthRateLimit.IPWindow),
		slog.Int("auth_rate_limit_email_max", c.AuthRateLimit.EmailMaxAttempts),
		slog.Duration("auth_rate_limit_email_window", c.AuthRateLimit.EmailWindow),
		slog.Int("auth_rate_limit_max_entries", c.AuthRateLimit.MaxEntries),
		slog.Any("trusted_origins", c.TrustedOrigins),
	)
}

// ScoutConfig holds validated runtime configuration for the Scout agent.
type ScoutConfig struct {
	AgentID           uuid.UUID
	EnvironmentID     uuid.UUID
	Hostname          string
	ControllerAddr    string
	HeartbeatInterval time.Duration
	ShutdownTimeout   time.Duration
	LogLevel          slog.Level
	LogLevelName      string
	Version           string
}

// LogValue returns a structured log representation of ScoutConfig.
func (c ScoutConfig) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("agent_id", c.AgentID.String()),
		slog.String("environment_id", c.EnvironmentID.String()),
		slog.String("hostname", c.Hostname),
		slog.String("controller_addr", c.ControllerAddr),
		slog.Duration("heartbeat_interval", c.HeartbeatInterval),
		slog.Duration("shutdown_timeout", c.ShutdownTimeout),
		slog.String("log_level", c.LogLevelName),
		slog.String("version", c.Version),
	)
}

// LoadControlPlaneFromEnv loads and validates control-plane configuration using process environment variables.
func LoadControlPlaneFromEnv() (ControlPlaneConfig, error) {
	return LoadControlPlane(os.LookupEnv)
}

// LoadControlPlane loads and validates control-plane configuration from the supplied lookup function.
func LoadControlPlane(lookup func(string) (string, bool)) (ControlPlaneConfig, error) {
	var errs []error

	env := envOrDefault(lookup, "AEGIS_ENV", defaultEnv)
	if !isValidEnv(env) {
		errs = append(errs, fmt.Errorf("AEGIS_ENV %q must be one of development, staging, production, test", env))
	}

	httpAddr := envOrDefault(lookup, "AEGIS_HTTP_ADDR", defaultHTTPAddr)
	if err := ValidateHTTPBindAddr(httpAddr); err != nil {
		errs = append(errs, fmt.Errorf("AEGIS_HTTP_ADDR: %w", err))
	}

	dbURL, ok := lookup("AEGIS_DATABASE_URL")
	dbURL = strings.TrimSpace(dbURL)
	if !ok || dbURL == "" {
		errs = append(errs, errors.New("AEGIS_DATABASE_URL is required"))
	} else if err := validateRuntimeDatabaseURL(dbURL); err != nil {
		errs = append(errs, fmt.Errorf("AEGIS_DATABASE_URL: %w", err))
	}

	logLevelName := strings.ToLower(envOrDefault(lookup, "AEGIS_LOG_LEVEL", defaultLogLevel))
	logLevel, err := ParseLogLevel(logLevelName)
	if err != nil {
		errs = append(errs, fmt.Errorf("AEGIS_LOG_LEVEL: %w", err))
	}

	shutdownTimeout, err := parseDurationOrDefault(lookup, "AEGIS_SHUTDOWN_TIMEOUT", defaultShutdownTimeout)
	if err != nil {
		errs = append(errs, fmt.Errorf("AEGIS_SHUTDOWN_TIMEOUT: %w", err))
	}

	version := envOrDefault(lookup, "AEGIS_VERSION", defaultVersion)
	if strings.TrimSpace(version) == "" {
		errs = append(errs, errors.New("AEGIS_VERSION must not be empty"))
	}

	maxOpen, err := parsePositiveIntOrDefault(lookup, "AEGIS_DB_MAX_OPEN_CONNS", defaultDBMaxOpenConns)
	if err != nil {
		errs = append(errs, fmt.Errorf("AEGIS_DB_MAX_OPEN_CONNS: %w", err))
	}

	maxIdle, err := parsePositiveIntOrDefault(lookup, "AEGIS_DB_MAX_IDLE_CONNS", defaultDBMaxIdleConns)
	if err != nil {
		errs = append(errs, fmt.Errorf("AEGIS_DB_MAX_IDLE_CONNS: %w", err))
	} else if maxOpen > 0 && maxIdle > maxOpen {
		errs = append(errs, fmt.Errorf("AEGIS_DB_MAX_IDLE_CONNS (%d) must not exceed AEGIS_DB_MAX_OPEN_CONNS (%d)", maxIdle, maxOpen))
	}

	connLifetime, err := parseDurationOrDefault(lookup, "AEGIS_DB_CONN_MAX_LIFETIME", defaultDBConnLifetime)
	if err != nil {
		errs = append(errs, fmt.Errorf("AEGIS_DB_CONN_MAX_LIFETIME: %w", err))
	}

	sessionTTL, err := parseDurationOrDefault(lookup, "AEGIS_AUTH_SESSION_TTL", auth.DefaultSessionTTL)
	if err != nil {
		errs = append(errs, fmt.Errorf("AEGIS_AUTH_SESSION_TTL: %w", err))
	} else if sessionTTL < time.Minute || sessionTTL > 30*24*time.Hour {
		errs = append(errs, fmt.Errorf("AEGIS_AUTH_SESSION_TTL (%s) must be between 1m and 720h", sessionTTL))
	}

	defaultCookieSecure := env == "production" || env == "staging"
	cookieSecure, err := parseBoolOrDefault(lookup, "AEGIS_AUTH_COOKIE_SECURE", defaultCookieSecure)
	if err != nil {
		errs = append(errs, fmt.Errorf("AEGIS_AUTH_COOKIE_SECURE: %w", err))
	} else if env == "production" && !cookieSecure {
		errs = append(errs, errors.New("AEGIS_AUTH_COOKIE_SECURE must be true in production"))
	}

	argon2MaxConcurrent, err := parsePositiveIntOrDefault(lookup, "AEGIS_AUTH_ARGON2_MAX_CONCURRENT", auth.DefaultArgon2MaxConcurrent)
	if err != nil {
		errs = append(errs, fmt.Errorf("AEGIS_AUTH_ARGON2_MAX_CONCURRENT: %w", err))
	} else if err := auth.ValidateArgon2MaxConcurrent(argon2MaxConcurrent); err != nil {
		errs = append(errs, fmt.Errorf("AEGIS_AUTH_ARGON2_MAX_CONCURRENT: %w", err))
	}

	rateCfg := auth.DefaultRateLimiterConfig()
	if rateCfg.IPMaxAttempts, err = parsePositiveIntOrDefault(lookup, "AEGIS_AUTH_RATE_LIMIT_IP_MAX", rateCfg.IPMaxAttempts); err != nil {
		errs = append(errs, fmt.Errorf("AEGIS_AUTH_RATE_LIMIT_IP_MAX: %w", err))
	}
	if rateCfg.IPWindow, err = parseDurationOrDefault(lookup, "AEGIS_AUTH_RATE_LIMIT_IP_WINDOW", rateCfg.IPWindow); err != nil {
		errs = append(errs, fmt.Errorf("AEGIS_AUTH_RATE_LIMIT_IP_WINDOW: %w", err))
	}
	if rateCfg.EmailMaxAttempts, err = parsePositiveIntOrDefault(lookup, "AEGIS_AUTH_RATE_LIMIT_EMAIL_MAX", rateCfg.EmailMaxAttempts); err != nil {
		errs = append(errs, fmt.Errorf("AEGIS_AUTH_RATE_LIMIT_EMAIL_MAX: %w", err))
	}
	if rateCfg.EmailWindow, err = parseDurationOrDefault(lookup, "AEGIS_AUTH_RATE_LIMIT_EMAIL_WINDOW", rateCfg.EmailWindow); err != nil {
		errs = append(errs, fmt.Errorf("AEGIS_AUTH_RATE_LIMIT_EMAIL_WINDOW: %w", err))
	}
	if rateCfg.MaxEntries, err = parsePositiveIntOrDefault(lookup, "AEGIS_AUTH_RATE_LIMIT_MAX_ENTRIES", rateCfg.MaxEntries); err != nil {
		errs = append(errs, fmt.Errorf("AEGIS_AUTH_RATE_LIMIT_MAX_ENTRIES: %w", err))
	} else if rateCfg.MaxEntries < 100 {
		errs = append(errs, fmt.Errorf("AEGIS_AUTH_RATE_LIMIT_MAX_ENTRIES (%d) must be at least 100", rateCfg.MaxEntries))
	}
	if err := rateCfg.Validate(); err != nil {
		errs = append(errs, fmt.Errorf("auth rate limit configuration: %w", err))
	}

	rawTrustedOrigins, _ := lookup("AEGIS_TRUSTED_ORIGINS")
	trustedOrigins, err := parseAndValidateTrustedOrigins(env, httpAddr, rawTrustedOrigins)
	if err != nil {
		errs = append(errs, fmt.Errorf("AEGIS_TRUSTED_ORIGINS: %w", err))
	}

	if len(errs) > 0 {
		return ControlPlaneConfig{}, errors.Join(errs...)
	}

	return ControlPlaneConfig{
		Env:                     env,
		HTTPAddr:                httpAddr,
		DatabaseURL:             dbURL,
		LogLevel:                logLevel,
		LogLevelName:            logLevelName,
		ShutdownTimeout:         shutdownTimeout,
		Version:                 version,
		DBMaxOpenConns:          maxOpen,
		DBMaxIdleConns:          maxIdle,
		DBConnLifetime:          connLifetime,
		AuthSessionTTL:          sessionTTL,
		AuthCookieSecure:        cookieSecure,
		AuthArgon2MaxConcurrent: argon2MaxConcurrent,
		AuthRateLimit:           rateCfg,
		TrustedOrigins:          trustedOrigins,
	}, nil
}

// LoadScoutFromEnv loads and validates Scout configuration using process environment variables.
func LoadScoutFromEnv() (ScoutConfig, error) {
	return LoadScout(os.LookupEnv, os.Hostname)
}

// LoadScout loads and validates Scout configuration from the supplied lookup and hostname providers.
func LoadScout(lookup func(string) (string, bool), hostnameFn func() (string, error)) (ScoutConfig, error) {
	var errs []error

	agentIDStr, ok := lookup("AEGIS_SCOUT_AGENT_ID")
	var agentID uuid.UUID
	if !ok || strings.TrimSpace(agentIDStr) == "" {
		errs = append(errs, errors.New("AEGIS_SCOUT_AGENT_ID is required"))
	} else if parsed, err := uuid.Parse(strings.TrimSpace(agentIDStr)); err != nil || parsed == uuid.Nil {
		errs = append(errs, errors.New("AEGIS_SCOUT_AGENT_ID must be a non-nil UUID"))
	} else {
		agentID = parsed
	}

	envIDStr, ok := lookup("AEGIS_SCOUT_ENV_ID")
	var envID uuid.UUID
	if !ok || strings.TrimSpace(envIDStr) == "" {
		errs = append(errs, errors.New("AEGIS_SCOUT_ENV_ID is required"))
	} else if parsed, err := uuid.Parse(strings.TrimSpace(envIDStr)); err != nil || parsed == uuid.Nil {
		errs = append(errs, errors.New("AEGIS_SCOUT_ENV_ID must be a non-nil UUID"))
	} else {
		envID = parsed
	}

	hostname := strings.TrimSpace(envOrDefault(lookup, "AEGIS_SCOUT_HOSTNAME", ""))
	if hostname == "" && hostnameFn != nil {
		h, err := hostnameFn()
		if err != nil {
			errs = append(errs, fmt.Errorf("resolve hostname: %w", err))
		} else {
			hostname = strings.TrimSpace(h)
		}
	}
	if hostname == "" {
		errs = append(errs, errors.New("AEGIS_SCOUT_HOSTNAME must not be empty"))
	}

	controllerAddr, ok := lookup("AEGIS_SCOUT_CONTROLLER_ADDR")
	controllerAddr = strings.TrimSpace(controllerAddr)
	if !ok || controllerAddr == "" {
		errs = append(errs, errors.New("AEGIS_SCOUT_CONTROLLER_ADDR is required"))
	} else if err := validateControllerAddr(controllerAddr); err != nil {
		errs = append(errs, fmt.Errorf("AEGIS_SCOUT_CONTROLLER_ADDR: %w", err))
	}

	heartbeatInterval, err := parseDurationOrDefault(lookup, "AEGIS_SCOUT_HEARTBEAT_INTERVAL", defaultHeartbeatPeriod)
	if err != nil {
		errs = append(errs, fmt.Errorf("AEGIS_SCOUT_HEARTBEAT_INTERVAL: %w", err))
	}

	shutdownTimeout, err := parseDurationOrDefault(lookup, "AEGIS_SHUTDOWN_TIMEOUT", defaultShutdownTimeout)
	if err != nil {
		errs = append(errs, fmt.Errorf("AEGIS_SHUTDOWN_TIMEOUT: %w", err))
	}

	logLevelName := strings.ToLower(envOrDefault(lookup, "AEGIS_LOG_LEVEL", defaultLogLevel))
	logLevel, err := ParseLogLevel(logLevelName)
	if err != nil {
		errs = append(errs, fmt.Errorf("AEGIS_LOG_LEVEL: %w", err))
	}

	version := envOrDefault(lookup, "AEGIS_VERSION", defaultVersion)
	if strings.TrimSpace(version) == "" {
		errs = append(errs, errors.New("AEGIS_VERSION must not be empty"))
	}

	if len(errs) > 0 {
		return ScoutConfig{}, errors.Join(errs...)
	}

	return ScoutConfig{
		AgentID:           agentID,
		EnvironmentID:     envID,
		Hostname:          hostname,
		ControllerAddr:    controllerAddr,
		HeartbeatInterval: heartbeatInterval,
		ShutdownTimeout:   shutdownTimeout,
		LogLevel:          logLevel,
		LogLevelName:      logLevelName,
		Version:           version,
	}, nil
}

// ParseLogLevel converts a textual log level into slog.Level.
func ParseLogLevel(raw string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("invalid log level %q (expected debug, info, warn, or error)", raw)
	}
}

// NewLogger constructs a JSON structured logger configured to the requested level.
func NewLogger(level slog.Level) *slog.Logger {
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: level,
	}))
}

// RedactDatabaseURL masks any password embedded in a PostgreSQL connection URL.
func RedactDatabaseURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" {
		return "<invalid-database-url>"
	}
	if u.User != nil {
		username := u.User.Username()
		if _, hasPass := u.User.Password(); hasPass {
			// Build explicit userinfo without url.UserPassword to avoid percent-encoding artifacts.
			u.User = url.User(username)
			redacted := u.String()
			return strings.Replace(redacted, username+"@", username+":REDACTED@", 1)
		}
	}
	return u.String()
}

func validateRuntimeDatabaseURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("must be a valid URL")
	}
	if u.Scheme != "postgres" && u.Scheme != "postgresql" {
		return fmt.Errorf("scheme %q must be postgres or postgresql", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("host is required")
	}
	if strings.Trim(u.Path, "/") == "" {
		return errors.New("database name is required")
	}
	if u.User == nil || u.User.Username() == "" {
		return errors.New("username is required")
	}
	username := u.User.Username()
	if username == ownerDatabaseUsername {
		return fmt.Errorf("runtime must not connect as migration owner %q; use %q", ownerDatabaseUsername, runtimeDatabaseUsername)
	}
	if username != runtimeDatabaseUsername {
		return fmt.Errorf("runtime must connect as %q, got %q", runtimeDatabaseUsername, username)
	}
	return nil
}

// ValidateHTTPBindAddr enforces that the P0 control-plane HTTP server binds only
// to a literal loopback IP address with a valid port until auth and RBAC exist.
func ValidateHTTPBindAddr(addr string) error {
	if err := validateHostPort(addr); err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid host:port %q: %w", addr, err)
	}
	if host == "" {
		return fmt.Errorf("bind address %q rejected: non-loopback binding is disabled until authentication and RBAC are available (use a literal loopback IP such as 127.0.0.1:8080 or [::1]:8080)", addr)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.Zone() != "" || !ip.IsLoopback() {
		return fmt.Errorf("bind address %q rejected: non-loopback and hostname binding is disabled until authentication and RBAC are available (use a literal loopback IP such as 127.0.0.1:8080 or [::1]:8080)", addr)
	}
	return nil
}

func validateHostPort(addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid host:port %q: %w", addr, err)
	}
	if portStr == "" {
		return errors.New("port is required")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid port %q", portStr)
	}
	_ = host
	return nil
}

func validateControllerAddr(raw string) error {
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return errors.New("invalid controller URL")
		}
		if u.Scheme != "grpc" && u.Scheme != "grpcs" && u.Scheme != "https" && u.Scheme != "http" {
			return fmt.Errorf("unsupported controller scheme %q", u.Scheme)
		}
		if u.Host == "" {
			return errors.New("controller host is required")
		}
		return nil
	}
	return validateHostPort(raw)
}

func isValidEnv(env string) bool {
	switch env {
	case "development", "staging", "production", "test":
		return true
	default:
		return false
	}
}

func envOrDefault(lookup func(string) (string, bool), key, fallback string) string {
	val, ok := lookup(key)
	if !ok {
		return fallback
	}
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return fallback
	}
	return trimmed
}

func parseDurationOrDefault(lookup func(string) (string, bool), key string, fallback time.Duration) (time.Duration, error) {
	val, ok := lookup(key)
	if !ok || strings.TrimSpace(val) == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(strings.TrimSpace(val))
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q", val)
	}
	if d <= 0 {
		return 0, errors.New("must be greater than zero")
	}
	return d, nil
}

func parsePositiveIntOrDefault(lookup func(string) (string, bool), key string, fallback int) (int, error) {
	val, ok := lookup(key)
	if !ok || strings.TrimSpace(val) == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(val))
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("must be a positive integer, got %q", val)
	}
	return n, nil
}

func parseBoolOrDefault(lookup func(string) (string, bool), key string, fallback bool) (bool, error) {
	val, ok := lookup(key)
	if !ok || strings.TrimSpace(val) == "" {
		return fallback, nil
	}
	b, err := strconv.ParseBool(strings.TrimSpace(val))
	if err != nil {
		return false, fmt.Errorf("must be a boolean (true or false), got %q", val)
	}
	return b, nil
}

func parseAndValidateTrustedOrigins(env, httpAddr, raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	isProdOrStaging := env == "production" || env == "staging"

	if trimmed == "" {
		if isProdOrStaging {
			return nil, fmt.Errorf("explicit HTTPS trusted origins are required in %s", env)
		}
		if err := ValidateHTTPBindAddr(httpAddr); err == nil {
			return []string{"http://" + httpAddr}, nil
		}
		return nil, nil
	}

	parts := strings.Split(trimmed, ",")
	seen := make(map[string]struct{}, len(parts))
	origins := make([]string, 0, len(parts))

	for _, part := range parts {
		candidate := strings.TrimSpace(part)
		if candidate == "" {
			return nil, errors.New("must not contain empty origin entries")
		}
		normalized, err := normalizeAndValidateOrigin(candidate, isProdOrStaging)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[normalized]; !dup {
			seen[normalized] = struct{}{}
			origins = append(origins, normalized)
		}
	}
	return origins, nil
}

func normalizeAndValidateOrigin(raw string, requireHTTPS bool) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid origin %q", raw)
	}
	scheme := strings.ToLower(u.Scheme)
	if requireHTTPS {
		if scheme != "https" {
			return "", fmt.Errorf("origin %q must use https scheme in staging/production", raw)
		}
	} else if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("origin %q must use http or https scheme", raw)
	}
	if u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("origin %q must not contain userinfo, path, query, or fragment", raw)
	}
	if u.Host == "" {
		return "", fmt.Errorf("origin %q must include a host", raw)
	}
	hostname := u.Hostname()
	if hostname == "" {
		return "", fmt.Errorf("origin %q has empty hostname", raw)
	}
	if port := u.Port(); port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return "", fmt.Errorf("origin %q has invalid port %q", raw, port)
		}
	}
	if !requireHTTPS && !isLoopbackHostname(hostname) {
		return "", fmt.Errorf("origin %q must be loopback-only in development/test", raw)
	}
	return scheme + "://" + strings.ToLower(u.Host), nil
}

func isLoopbackHostname(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Zone() == "" && ip.IsLoopback()
}
