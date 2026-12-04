package main

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/unknownmember4u/aegis/internal/config"
)

func TestScoutGracefulShutdown(t *testing.T) {
	cfg := config.ScoutConfig{
		AgentID:           uuid.New(),
		EnvironmentID:     uuid.New(),
		Hostname:          "test-host",
		ControllerAddr:    "127.0.0.1:9090",
		HeartbeatInterval: 20 * time.Millisecond,
		ShutdownTimeout:   time.Second,
		LogLevel:          slog.LevelInfo,
		LogLevelName:      "info",
		Version:           "0.1.0-test",
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	if err := run(ctx, cfg, logger); err != nil {
		t.Fatalf("scout run returned unexpected error: %v", err)
	}
}
