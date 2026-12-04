package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/unknownmember4u/aegis/internal/api"
	"github.com/unknownmember4u/aegis/internal/audit"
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

	handler := api.NewHandler(api.Deps{
		Store: db,
		AuditVerifier: api.AuditVerifierFunc(func(ctx context.Context) (audit.Report, error) {
			return audit.VerifyChain(ctx, db.Raw())
		}),
		Logger:  logger,
		Version: cfg.Version,
		Env:     cfg.Env,
	})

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
