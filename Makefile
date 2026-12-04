# AEGIS development commands

GO ?= go
GOPATH_BIN := $(shell $(GO) env GOPATH)/bin
GOOSE ?= $(GOPATH_BIN)/goose
ENV_FILE ?= .env
MIGRATIONS_DIR ?= migrations
COMPOSE_FILE ?= deploy/compose/compose.yaml

.PHONY: help check-tools fmt lint test test-unit test-integration build check
.PHONY: proto api-validate migrate-status migrate-version migrate-up audit-verify
.PHONY: dev-up dev-down

# Load local credentials and execute Goose using the migration owner role (aegis).
GOOSE_RUN = set -a && . "$(CURDIR)/$(ENV_FILE)" && set +a && \
	GOOSE_DRIVER=postgres \
	GOOSE_DBSTRING="postgres://aegis:$${AEGIS_DB_PASSWORD}@127.0.0.1:5432/aegis?sslmode=disable" \
	GOOSE_MIGRATION_DIR="$(MIGRATIONS_DIR)" \
	"$(GOOSE)"

help: ## Display available development commands
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  %-18s %s\n", $$1, $$2}'

check-tools: ## Verify required development tools
	@for tool in go git docker protoc python3 node pnpm; do \
		if command -v "$$tool" >/dev/null 2>&1; then \
			printf "  [OK] %s\n" "$$tool"; \
		else \
			printf "  [MISSING] %s\n" "$$tool"; \
			exit 1; \
		fi; \
	done
	@test -x "$(GOOSE)" || (echo "  [MISSING] Goose: $(GOOSE)"; exit 1)
	@echo "  [OK] Goose"
	@test -x "$(GOPATH_BIN)/protoc-gen-go" || (echo "  [MISSING] protoc-gen-go: $(GOPATH_BIN)/protoc-gen-go"; exit 1)
	@echo "  [OK] protoc-gen-go"
	@test -x "$(GOPATH_BIN)/protoc-gen-go-grpc" || (echo "  [MISSING] protoc-gen-go-grpc: $(GOPATH_BIN)/protoc-gen-go-grpc"; exit 1)
	@echo "  [OK] protoc-gen-go-grpc"
	@docker compose version >/dev/null

fmt: ## Format Go source files
	@gofmt -w ./cmd ./internal ./test

lint: ## Verify formatting and run Go static analysis
	@unformatted="$$(gofmt -l ./cmd ./internal ./test)"; \
	if [ -n "$$unformatted" ]; then \
		echo "Unformatted files:"; \
		echo "$$unformatted"; \
		exit 1; \
	fi
	$(GO) vet ./...

test: test-unit ## Run unit tests

test-unit: ## Run Go unit tests
	$(GO) test ./...

test-integration: ## Run isolated PostgreSQL integration tests
	@test -f "$(ENV_FILE)" || (echo "Missing $(ENV_FILE)"; exit 1)
	@set -a && . "$(CURDIR)/$(ENV_FILE)" && set +a && \
		$(GO) test -v -tags=integration ./test/integration/...

build: ## Build all Go commands
	$(GO) build ./cmd/...

check: fmt lint test-unit build api-validate ## Run core local checks
	@test -x "$(GOOSE)" || (echo "Goose not found: $(GOOSE)"; exit 1)
	@$(GOOSE) -dir "$(MIGRATIONS_DIR)" validate

proto: ## Generate Go code from Protocol Buffer contracts
	@mkdir -p internal/pb
	@PATH="$(GOPATH_BIN):$$PATH" protoc \
		--proto_path=proto \
		--proto_path=/usr/include \
		--go_out=internal/pb --go_opt=paths=source_relative \
		--go-grpc_out=internal/pb --go-grpc_opt=paths=source_relative \
		proto/aegis/v1/*.proto
	@gofmt -w ./internal/pb

api-validate: ## Validate OpenAPI 3.1 contract
	$(GO) test -v ./internal/api -run TestOpenAPIContractValid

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

audit-verify: ## Verify audit hash chain integrity (read-only as aegis_app)
	@test -f "$(ENV_FILE)" || (echo "Missing $(ENV_FILE)"; exit 1)
	@set -a && . "$(CURDIR)/$(ENV_FILE)" && set +a && \
		AEGIS_DATABASE_URL="postgres://aegis_app:$${AEGIS_APP_DB_PASSWORD}@127.0.0.1:5432/aegis?sslmode=disable" \
		$(GO) run ./cmd/aegisctl audit verify

dev-up: ## Start local PostgreSQL container
	docker compose --env-file "$(ENV_FILE)" -f "$(COMPOSE_FILE)" up -d --wait

dev-down: ## Stop local PostgreSQL container
	docker compose --env-file "$(ENV_FILE)" -f "$(COMPOSE_FILE)" down
