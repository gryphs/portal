SHELL := /bin/sh
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
GO ?= go
NPM ?= npm
ARCH ?= $(shell $(GO) env GOARCH)
OUT ?= bin/portal
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build web-deps frontend binary check test race

build: web-deps
	$(MAKE) frontend
	$(MAKE) binary

web-deps:
	cd web && $(NPM) ci --no-fund --no-audit

frontend:
	cd web && $(NPM) run build

binary:
	@test -s web/static/build/index.html || { echo 'Missing web assets. Run make build first.'; exit 1; }
	mkdir -p $(dir $(OUT))
	CGO_ENABLED=0 GOOS=linux GOARCH=$(ARCH) $(GO) build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o "$(OUT)" ./cmd/portal

test:
	$(GO) test ./...

race:
	$(GO) test -race ./...

check:
	cd web && $(NPM) run check
	$(GO) vet ./...
	$(MAKE) test
