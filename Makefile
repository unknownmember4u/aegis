# AEGIS development commands

GO ?= go
GOOSE ?= $(HOME)/go/bin/goose
ENV_FILE ?= .env
MIGRATIONS_DIR ?= migrations

.PHONY: help check-tools fmt test build vet check
.PHONY: migrate-status migrate-version migrate-up migrate-down

# Load local credentials and execute Goose.
GOOSE_RUN = set -a && . "$(CURDIR)/$(ENV_FILE)" && set +a && \
	GOOSE_DRIVER=postgres \
	GOOSE_DBSTRING="postgres://aegis:$${AEGIS_DB_PASSWORD}@127.0.0.1:5432/aegis?sslmode=disable" \
	GOOSE_MIGRATION_DIR="$(MIGRATIONS_DIR)" \
	"$(GOOSE)"

help: ## Display available development commands
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  %-18s %s\n", $$1, $$2}'

check-tools: ## Verify required development tools
	@for tool in go git docker python3 node pnpm; do \
		if command -v "$$tool" >/dev/null 2>&1; then \
			printf "  [OK] %s\n" "$$tool"; \
		else \
			printf "  [MISSING] %s\n" "$$tool"; \
			exit 1; \
		fi; \
	done
	@test -x "$(GOOSE)" || \
		(echo "  [MISSING] Goose: $(GOOSE)"; exit 1)
	@echo "  [OK] Goose"
	@docker compose version >/dev/null

fmt: ## Format Go source files
	@find cmd internal -type f -name '*.go' -print0 | xargs -0 -r gofmt -w

test: ## Run Go tests
	$(GO) test ./...

build: ## Build Go application packages
	$(GO) build ./cmd/...

vet: ## Run Go static analysis
	$(GO) vet ./...

check: fmt vet test ## Run formatting, static analysis and tests

migrate-status: ## Show database migration status
	@test -f "$(ENV_FILE)" || (echo "Missing $(ENV_FILE)"; exit 1)
	@test -x "$(GOOSE)" || (echo "Goose not found: $(GOOSE)"; exit 1)
	@$(GOOSE_RUN) status

migrate-version: ## Show current database migration version
	@test -f "$(ENV_FILE)" || (echo "Missing $(ENV_FILE)"; exit 1)
	@test -x "$(GOOSE)" || (echo "Goose not found: $(GOOSE)"; exit 1)
	@$(GOOSE_RUN) version

migrate-up: ## Apply pending database migrations
	@test -f "$(ENV_FILE)" || (echo "Missing $(ENV_FILE)"; exit 1)
	@test -x "$(GOOSE)" || (echo "Goose not found: $(GOOSE)"; exit 1)
	@$(GOOSE_RUN) up

migrate-down: ## Roll back the latest database migration
	@test -f "$(ENV_FILE)" || (echo "Missing $(ENV_FILE)"; exit 1)
	@test -x "$(GOOSE)" || (echo "Goose not found: $(GOOSE)"; exit 1)
	@$(GOOSE_RUN) down
