.DEFAULT_GOAL := help
SHELL := /bin/bash

VERSION ?= $(shell cat VERSION 2>/dev/null || echo 0.0.0)
GO ?= go
NPM ?= npm
COMPOSE ?= docker compose
COMPOSE_FILE := deploy/docker/docker-compose.yml
ENV_FILE ?= .env
COMPOSE_ENV := $(if $(wildcard $(ENV_FILE)),--env-file $(ENV_FILE),)
SMOKE_URL ?= http://127.0.0.1:18080

.PHONY: help web-deps web build test vet fmt fmt-check check run install docker up down logs smoke deploy clean distclean

help:
	@echo "WiFi Test Tool $(VERSION) — available targets:"
	@echo "  web-deps   Install frontend dependencies if node_modules is missing"
	@echo "  web        Build Vue frontend into web/dist"
	@echo "  build      Build frontend, embed it and compile bin/wifi-test-tool"
	@echo "  test       Run Go unit/API tests with -race"
	@echo "  vet        Run go vet"
	@echo "  fmt        Format Go sources with gofmt"
	@echo "  fmt-check  Verify Go formatting"
	@echo "  check      Run fmt-check, vet, test and frontend build"
	@echo "  run        Build and run locally with scripts/run.sh --no-build"
	@echo "  install    One-command Docker install/start with scripts/install.sh"
	@echo "  docker     Build the Docker image ($(COMPOSE_FILE))"
	@echo "  up         Build and start with Docker Compose"
	@echo "  down       Stop Docker Compose (keeps wifi-data volume)"
	@echo "  logs       Follow container logs"
	@echo "  smoke      Run scripts/smoke.sh against $(SMOKE_URL)"
	@echo "  deploy     Deploy to a remote host with scripts/deploy_to_remote.py --up --smoke"
	@echo "  clean      Remove local build artifacts"
	@echo "  distclean  Remove build artifacts and web/node_modules"

web-deps:
	@if [ ! -d web/node_modules ]; then \
		echo "[*] installing frontend dependencies"; \
		cd web && $(NPM) ci --no-audit --no-fund; \
	fi

web: web-deps
	cd web && $(NPM) run build

build: web
	@mkdir -p internal/webui/dist bin
	@find internal/webui/dist -mindepth 1 ! -name .gitkeep -delete
	@cp -r web/dist/. internal/webui/dist/
	@$(GO) build -trimpath -ldflags "-s -w" -o bin/wifi-test-tool ./cmd/server
	@echo "[ok] built bin/wifi-test-tool"

test:
	$(GO) test -race -count=1 ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -w cmd internal version.go

fmt-check:
	@files="$$(gofmt -l cmd internal version.go)"; \
	if [ -n "$$files" ]; then \
		echo "[!] gofmt required for:"; echo "$$files"; exit 1; \
	fi
	@echo "[ok] gofmt clean"

check: fmt-check vet test web

run: build
	./scripts/run.sh --no-build

install:
	bash scripts/install.sh

docker:
	$(COMPOSE) -f $(COMPOSE_FILE) $(COMPOSE_ENV) build

up: docker
	$(COMPOSE) -f $(COMPOSE_FILE) $(COMPOSE_ENV) up -d

down:
	$(COMPOSE) -f $(COMPOSE_FILE) $(COMPOSE_ENV) down

logs:
	$(COMPOSE) -f $(COMPOSE_FILE) $(COMPOSE_ENV) logs -f --tail 200 wifi-test-tool

smoke:
	bash scripts/smoke.sh $(SMOKE_URL)

deploy:
	python3 scripts/deploy_to_remote.py --up --smoke

clean:
	rm -rf bin web/dist
	find internal/webui/dist -mindepth 1 ! -name .gitkeep -delete 2>/dev/null || true

distclean: clean
	rm -rf web/node_modules
