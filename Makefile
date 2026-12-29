SHELL := /bin/sh
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
GO ?= go
NPM ?= npm
NODE ?= node
ARCH ?= $(shell $(GO) env GOARCH)
OUT ?= bin/portal
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: verify-binary build web-deps frontend inventory binary check test race e2e e2e-only

build: web-deps
	$(MAKE) frontend
	$(MAKE) binary

web-deps:
	cd web && $(NPM) ci --ignore-scripts --no-fund --no-audit

frontend:
	cd web && $(NPM) run build

inventory:
	GO="$(GO)" GOOS=linux GOARCH=$(ARCH) CGO_ENABLED=0 PORTAL_VERSION="$(VERSION)" $(NODE) web/scripts/inventory.mjs

binary: inventory
	@test -s web/static/build/index.html || { echo 'Missing web assets. Run make build first.'; exit 1; }
	mkdir -p $(dir $(OUT))
	CGO_ENABLED=0 GOOS=linux GOARCH=$(ARCH) $(GO) build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o "$(OUT)" ./cmd/portal

verify-binary:
	GO="$(GO)" $(NODE) scripts/verify-binary.mjs "$(OUT)" "$(VERSION)" "$(ARCH)"

test:
	$(GO) test ./...

race:
	$(GO) test -race ./...

e2e:
	$(MAKE) frontend
	$(MAKE) binary
	$(MAKE) e2e-only

e2e-only:
	cd web && ./node_modules/.bin/tsc --noEmit -p tests
	PORTAL_E2E_BINARY="$(abspath $(OUT))" $(GO) test -tags=e2e -count=1 -timeout=4m -v ./integration

check:
	$(NODE) --test web/scripts/embedded.test.mjs
	cd web && $(NPM) run check
	$(GO) vet ./...
	$(MAKE) test
