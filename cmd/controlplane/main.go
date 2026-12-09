package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/unknownmember4u/aegis/internal/api"
	"github.com/unknownmember4u/aegis/internal/audit"
	"github.com/unknownmember4u/aegis/internal/auth"
	"github.com/unknownmember4u/aegis/internal/config"
	"github.com/unknownmember4u/aegis/internal/store"
)

func main() {
	cfg, err := config.LoadControlPlaneFromEnv()
	if err != nil {
		fmt.Fprintf(os.Stderr, "configuration error: %v\n", err)
		os.Exit(1)
	}

	logger := config.NewLogger(cfg.LogLevel)
	logger.Info("starting AEGIS control plane", "config", cfg)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	db, err := store.Open(ctx, store.PoolConfig{
		DatabaseURL:     cfg.DatabaseURL,
		MaxOpenConns:    cfg.DBMaxOpenConns,
		MaxIdleConns:    cfg.DBMaxIdleConns,
		ConnMaxLifetime: cfg.DBConnLifetime,
		ConnMaxIdleTime: 5 * time.Minute,
	})
	if err != nil {
		logger.Error("failed to initialize database connection", "error", err.Error())
		os.Exit(1)
	}
	defer func() {
		if closeErr := db.Close(); closeErr != nil {
			logger.Error("failed to close database pool", "error", closeErr.Error())
		}
	}()

	handler, err := newControlPlaneHandler(cfg, db, logger)
	if err != nil {
		logger.Error("failed to initialize HTTP handler", "error", err.Error())
		os.Exit(1)
	}

	srv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("HTTP server listening", "addr", cfg.HTTPAddr)
		if serveErr := srv.ListenAndServe(); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	select {
	case serveErr := <-errCh:
		if serveErr != nil {
			logger.Error("HTTP server stopped unexpectedly", "error", serveErr.Error())
			os.Exit(1)
		}
	case <-ctx.Done():
		logger.Info("shutdown signal received")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
		defer cancel()
		if shutdownErr := srv.Shutdown(shutdownCtx); shutdownErr != nil {
			logger.Error("graceful shutdown failed", "error", shutdownErr.Error())
			os.Exit(1)
		}
		logger.Info("control plane shut down cleanly")
	}
}

func newControlPlaneHandler(cfg config.ControlPlaneConfig, db *store.DB, logger *slog.Logger) (http.Handler, error) {
	hasher, err := auth.NewPasswordHasher(auth.DefaultArgon2Params(), cfg.AuthArgon2MaxConcurrent)
	if err != nil {
		return nil, fmt.Errorf("init password hasher: %w", err)
	}
	sessionMgr, err := auth.NewSessionManagerWithHasher(db, cfg.AuthSessionTTL, hasher)
	if err != nil {
		return nil, fmt.Errorf("init session manager: %w", err)
	}
	rateLimiter, err := auth.NewAuthRateLimiter(cfg.AuthRateLimit)
	if err != nil {
		return nil, fmt.Errorf("init rate limiter: %w", err)
	}
	authorizer, err := auth.NewAuthorizer(db)
	if err != nil {
		return nil, fmt.Errorf("init authorizer: %w", err)
	}

	return api.NewHandler(api.Deps{
		Store:          db,
		AuthStore:      db,
		RBACStore:      db,
		PasswordHasher: hasher,
		SessionManager: sessionMgr,
		RateLimiter:    rateLimiter,
		Authorizer:     authorizer,
		AuditVerifier: api.AuditVerifierFunc(func(ctx context.Context) (audit.Report, error) {
			return audit.VerifyChain(ctx, db.Raw())
		}),
		Logger:         logger,
		Version:        cfg.Version,
		Env:            cfg.Env,
		SessionTTL:     cfg.AuthSessionTTL,
		CookieSecure:   cfg.AuthCookieSecure,
		TrustedOrigins: cfg.TrustedOrigins,
	}), nil
}
