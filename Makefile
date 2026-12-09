GO_TOOLCHAIN := /home/pi/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.27.5.linux-arm64/bin/go
ifneq (,$(wildcard $(GO_TOOLCHAIN)))
GO ?= $(GO_TOOLCHAIN)
else
GO ?= go
endif

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "2026.12.0-dev")
BUILD_DIR := build
LDFLAGS := -s -w -X main.Version=$(VERSION)

.PHONY: all build build-pgo test test-fips verify bench ffi forge msf clean

all: build

build:
	mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/qaudit ./cmd/qaudit
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/qauditd ./cmd/qauditd

build-pgo:
	mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 $(GO) run ./cmd/qaudit-forge verify -pgo-out default.pgo.tmp
	@if [ -s default.pgo.tmp ]; then mv default.pgo.tmp cmd/qaudit/default.pgo; fi
	CGO_ENABLED=0 $(GO) build -trimpath -pgo=cmd/qaudit/default.pgo -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/qaudit ./cmd/qaudit
	CGO_ENABLED=0 $(GO) build -trimpath -pgo=cmd/qaudit/default.pgo -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/qauditd ./cmd/qauditd

test:
	$(GO) vet ./...
	$(GO) test ./...
	$(GO) test -tags ja4plus_noncommercial ./pkg/fingerprint

test-fips:
	GOFIPS140=latest GODEBUG=fips140=only $(GO) test ./...

verify: test test-fips

bench:
	$(GO) test -run=^$$ -bench=. -benchmem ./pkg/iobuf ./pkg/probers/tlsraw ./pkg/vuln/engine ./pkg/policy

ffi:
	mkdir -p $(BUILD_DIR)
	CGO_ENABLED=1 $(GO) build -trimpath -buildmode=c-shared -o $(BUILD_DIR)/libqaudit.so ./cmd/libqaudit

forge:
	mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/qaudit-forge ./cmd/qaudit-forge

msf:
	mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/msf_qaudit_compliance ./integrations/metasploit/qaudit_compliance.go

clean:
	rm -rf $(BUILD_DIR)/ *.test *.out default.pgo.tmp
