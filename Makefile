.DEFAULT_GOAL := help
.PHONY: help build test integration check cross db-up db-down dev admin

help:
	@echo "make dev           Start local PostgreSQL and run oiamd over HTTPS"
	@echo "make admin ARGS=…  Run oiam-admin against the local development database"
	@echo "make db-down       Stop local PostgreSQL, keeping data"
	@echo "make check         Check formatting, dependencies, vet, race tests and build"
	@echo "make integration   Run race tests against a disposable PostgreSQL container"
	@echo "make cross         Build Linux amd64 and arm64 binaries"

build:
	CGO_ENABLED=0 go build -mod=readonly -trimpath -o bin/ ./cmd/oiamd ./cmd/oiam-admin

test:
	go test -mod=readonly -race ./...

integration:
	@./scripts/integration.sh

check:
	@test -z "$$(gofmt -l cmd internal migrations)" || { gofmt -l cmd internal migrations; exit 1; }
	go mod tidy -diff
	go mod verify
	go vet -mod=readonly ./...
	$(MAKE) test
	$(MAKE) build

cross:
	@set -e; for arch in amd64 arm64; do \
		echo "Building linux/$$arch"; \
		for name in oiamd oiam-admin; do \
			CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build -mod=readonly -trimpath -o bin/$$name-linux-$$arch ./cmd/$$name; \
		done; \
	done

.local/pg-password:
	@umask 077; mkdir -p .local && openssl rand -hex 24 > "$@.tmp" && mv "$@.tmp" "$@"

db-up: .local/pg-password
	docker compose up -d --wait db

db-down:
	docker compose down

dev: build db-up
	@./scripts/dev.sh ./bin/oiamd

admin: build db-up
	@./scripts/dev.sh ./bin/oiam-admin $(ARGS)
