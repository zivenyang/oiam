.DEFAULT_GOAL := help
.PHONY: help build test check cross db-up db-down dev

help:
	@echo "make dev       Start local PostgreSQL and run oiamd in the foreground"
	@echo "make db-down   Stop local PostgreSQL, keeping data"
	@echo "make check     Check formatting, dependencies, vet, race tests and build"
	@echo "make cross     Build Linux amd64 and arm64 binaries"

build:
	CGO_ENABLED=0 go build -mod=readonly -trimpath -o bin/oiamd ./cmd/oiamd

test:
	go test -mod=readonly -race ./...

check:
	@test -z "$$(gofmt -l cmd internal)" || { gofmt -l cmd internal; exit 1; }
	go mod tidy -diff
	go mod verify
	go vet -mod=readonly ./...
	$(MAKE) test
	$(MAKE) build

cross:
	@set -e; for arch in amd64 arm64; do \
		echo "Building linux/$$arch"; \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build -mod=readonly -trimpath -o bin/oiamd-linux-$$arch ./cmd/oiamd; \
	done

.local/pg-password:
	@umask 077; mkdir -p .local && openssl rand -hex 24 > "$@.tmp" && mv "$@.tmp" "$@"

db-up: .local/pg-password
	docker compose up -d --wait db

db-down:
	docker compose down

dev: build db-up
	@export OIAM_DATABASE_URL="postgres://oiam:$$(cat .local/pg-password)@127.0.0.1:$${OIAM_DEV_PG_PORT:-15439}/oiam?sslmode=disable"; \
	exec ./bin/oiamd
