# AEGIS development commands

GO ?= go

.PHONY: help check-tools fmt test build vet check

help: ## Display available development commands
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  %-14s %s\n", $$1, $$2}'

check-tools: ## Verify required development tools
	@for tool in go git docker python3 node pnpm; do \
		if command -v "$$tool" >/dev/null 2>&1; then \
			printf "  [OK] %s\n" "$$tool"; \
		else \
			printf "  [MISSING] %s\n" "$$tool"; \
			exit 1; \
		fi; \
	done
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
