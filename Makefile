.DEFAULT_GOAL := help
.PHONY: help build test integration check cross db-up db-down dev admin m2 m2-dev m2-browser m3 m3-dev m3-joint m4 m4-direct m3.5

help:
	@echo "make m5            Check M5 contracts, disposable DB, CLI and HTTPS reference peers"
	@echo "make m5-joint      Verify product driver evidence (M5_DRIVER, MODE=all|central|direct)"
	@echo "make m4-joint     Real peers and browser confirmation (MODE=all|central|direct)"
	@echo "make m3.5          Check bilateral contracts and isolated peers (SCENARIO=local by default)"
	@echo "make m4            Check both write profiles, migration, CLI and mTLS peers"
	@echo "make m4-direct     Check bilateral write vectors and synthetic peers offline"
	@echo "make m3-joint      Check sibling working trees, browser SSO, Chat, files and rollback"
	@echo "make m3            Exercise delegation contracts, keys, CLI and mTLS with a disposable DB"
	@echo "make m3-dev        Start the local M2 stack with read delegation enabled"
	@echo "make m2            Exercise M2 with a disposable DB, mTLS peers and CoreOS"
	@echo "make m2-browser    Run the three-origin browser test with OIAM_TEST_CHROME"
	@echo "make m2-dev        Start disposable oiam with OIAM_PILOT_UUID for joint tests"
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

m2:
	@./scripts/integration.sh -v ./internal/bridge ./internal/platform ./internal/v1 ./cmd/oiamd

m3:
	@./scripts/integration.sh -v -run '^TestM3' ./...

.PHONY: m4-vectors
m4-vectors:
	@python3 contracts/test_m4.py
	@python3 contracts/test_m4_direct.py
	@python3 -B contracts/test_m4_state.py

m4-direct: m4-vectors
	@GOPROXY=off GOWORK=off GOTOOLCHAIN=local go test -mod=readonly -race -count=1 -run '^TestM4Direct' ./contracts

m4: m4-vectors
	@./scripts/integration.sh -v -run '^TestM4' ./...

.PHONY: m4-joint
MODE ?= all
m4-joint:
	@./scripts/m4_joint/run.sh "$(MODE)"

SCENARIO ?= local
m3.5:
	@./scripts/m3.5.sh "$(SCENARIO)"

m3-joint:
	@./scripts/m3-joint.sh
	@./scripts/m3_joint/rollback.sh

m3-dev: build
	@OIAM_M3_DEV=1 ./scripts/m2-dev.sh "$$OIAM_PILOT_UUID"

m2-browser:
	@test -x "$$OIAM_TEST_CHROME" || { echo "Set OIAM_TEST_CHROME to a Chromium executable"; exit 1; }
	@./scripts/integration.sh -v -run '^TestM2Browser$$' ./cmd/oiamd

m2-dev: build
	@OIAM_M3_DEV=0 ./scripts/m2-dev.sh "$$OIAM_PILOT_UUID"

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

.PHONY: m5 m5-vectors m5-joint
m5-vectors:
	@shasum -a 256 -c contracts/m5.sha256
	@python3 -IB contracts/m5/check.py
	@GOPROXY=off GOWORK=off GOTOOLCHAIN=local go test -count=1 contracts/m5/vectors_test.go
	@python3 -B scripts/test_m5_joint.py

m5: m5-vectors
	@./scripts/m5.sh

m5-joint: m5-vectors
	@MODE="$(MODE)" python3 -IB scripts/m5_joint.py
