# pqcheck build and test targets. Needs only Go; lint tools run with go run.

BIN      := pqcheck
PKG      := github.com/jverhoeks/postquantum
VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS  := -s -w -X $(PKG)/internal/model.Version=$(VERSION)
PLATFORMS := darwin/amd64 darwin/arm64 linux/amd64 linux/arm64

STATICCHECK := honnef.co/go/tools/cmd/staticcheck@v0.8.2
GOVULNCHECK := golang.org/x/vuln/cmd/govulncheck@v1.10.0
FUZZTIME    ?= 10s

.PHONY: all build install test race cover e2e fuzz fmt fmt-check vet staticcheck vuln lint check dist clean

all: check build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/pqcheck

install:
	CGO_ENABLED=0 go install -trimpath -ldflags "$(LDFLAGS)" ./cmd/pqcheck

test:
	go test ./...

race:
	go test -race ./...

cover:
	go test -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -1

# The end-to-end probes against local servers. With OpenSSL 3.5 or later,
# set PQCHECK_OPENSSL to it; PQCHECK_REQUIRE_PQ=1 fails instead of skipping.
e2e:
	go test -v -run 'TestE2E' ./internal/probe/

# Each fuzz target for FUZZTIME. Go runs one -fuzz target at a time.
fuzz:
	@set -e; for pkg in $$(go list ./...); do \
		for f in $$(go test -list '^Fuzz' $$pkg | grep '^Fuzz' || true); do \
			echo "== $$pkg $$f"; \
			go test -run '^$$' -fuzz "^$$f\$$" -fuzztime $(FUZZTIME) $$pkg; \
		done; \
	done

fmt:
	gofmt -w .

fmt-check:
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

vet:
	go vet ./...

staticcheck:
	go run $(STATICCHECK) ./...

vuln:
	go run $(GOVULNCHECK) ./...

lint: fmt-check vet staticcheck

check: lint race

# Static release binaries in dist/, one tar.gz per platform, plus SHA256SUMS.
dist:
	@rm -rf dist && mkdir -p dist
	@set -e; for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; name=$(BIN)-$(VERSION)-$$os-$$arch; \
		echo "== $$name"; \
		mkdir -p dist/$$name; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$$name/$(BIN) ./cmd/pqcheck; \
		cp README.md dist/$$name/; \
		tar -C dist -czf dist/$$name.tar.gz $$name; \
		rm -rf dist/$$name; \
	done
	@cd dist && (command -v sha256sum >/dev/null && sha256sum *.tar.gz || shasum -a 256 *.tar.gz) > SHA256SUMS
	@cat dist/SHA256SUMS

clean:
	rm -rf dist coverage.out $(BIN)
