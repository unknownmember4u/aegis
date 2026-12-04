package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/unknownmember4u/aegis/internal/config"
	aegisv1 "github.com/unknownmember4u/aegis/internal/pb/aegis/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func main() {
	cfg, err := config.LoadScoutFromEnv()
	if err != nil {
		fmt.Fprintf(os.Stderr, "scout configuration error: %v\n", err)
		os.Exit(1)
	}

	logger := config.NewLogger(cfg.LogLevel)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, cfg, logger); err != nil {
		logger.Error("scout exited with error", "error", err.Error())
		os.Exit(1)
	}
}

func run(ctx context.Context, cfg config.ScoutConfig, logger *slog.Logger) error {
	logger.Info("starting AEGIS scout agent",
		"config", cfg,
		"outbound_only", true,
		"arbitrary_shell_execution", false,
	)

	identity := &aegisv1.AgentIdentity{
		AgentId:       &aegisv1.UUID{Value: cfg.AgentID.String()},
		EnvironmentId: &aegisv1.UUID{Value: cfg.EnvironmentID.String()},
		Hostname:      cfg.Hostname,
		AgentVersion:  cfg.Version,
	}

	ticker := time.NewTicker(cfg.HeartbeatInterval)
	defer ticker.Stop()

	emitHeartbeat(logger, identity, cfg.ControllerAddr)

	for {
		select {
		case <-ctx.Done():
			logger.Info("scout shutdown signal received", "shutdown_timeout", cfg.ShutdownTimeout)
			return nil
		case <-ticker.C:
			emitHeartbeat(logger, identity, cfg.ControllerAddr)
		}
	}
}

func emitHeartbeat(logger *slog.Logger, identity *aegisv1.AgentIdentity, controllerAddr string) {
	now := time.Now().UTC()
	hb := &aegisv1.AgentHeartbeat{
		Metadata: &aegisv1.RequestMetadata{
			CorrelationId: &aegisv1.UUID{Value: uuid.NewString()},
			SentAt:        timestamppb.New(now),
			ClientVersion: identity.GetAgentVersion(),
		},
		Identity:   identity,
		Status:     aegisv1.HealthStatus_HEALTH_STATUS_HEALTHY,
		ObservedAt: timestamppb.New(now),
	}

	// Outbound gRPC transport is established when Phase 1 agent streaming handlers are wired.
	logger.Debug("prepared outbound scout heartbeat",
		"controller_addr", controllerAddr,
		"correlation_id", hb.GetMetadata().GetCorrelationId().GetValue(),
		"agent_id", hb.GetIdentity().GetAgentId().GetValue(),
	)
}
