# All Go commands run inside the golang container via scripts/go.
GO      := ./scripts/go
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT)

# macOS code-signing identity. "-" is ad-hoc: Keychain will ask again after
# every rebuild. Use a stable identity (e.g. a self-signed "Code Signing"
# certificate in your login keychain) so "Always Allow" survives rebuilds.
CODESIGN_IDENTITY ?= -

# The Mac's own architecture, even from a Rosetta (x86_64) terminal.
MAC_ARCH = $(shell [ "$$(sysctl -n hw.optional.arm64 2>/dev/null)" = 1 ] && echo arm64 || echo amd64)

.PHONY: all test vet build darwin linux sign install uninstall clean check-dialog

all: vet test build

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...
	GOOS=darwin GOARCH=arm64 $(GO) vet ./...

build: darwin linux

darwin: check-dialog
	GOOS=darwin GOARCH=arm64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/vault-ssh-agent-darwin-arm64 .
	GOOS=darwin GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/vault-ssh-agent-darwin-amd64 .

linux:
	GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/vault-ssh-agent-linux-amd64 .
	GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/vault-ssh-agent-linux-arm64 .

# The approval dialog is AppleScript embedded in the binary; on a Mac, refuse
# to build if it doesn't compile (osacompile is part of macOS, not Go).
check-dialog:
	@if command -v osacompile >/dev/null; then \
		for f in internal/prompt/*.applescript; do \
			osacompile -o /tmp/vault-ssh-agent-dialog.scpt "$$f" || exit 1; \
		done && rm -f /tmp/vault-ssh-agent-dialog.scpt; \
	else echo "osacompile not found; skipping dialog syntax check"; fi

# Runs on the macOS host (codesign only; no Go).
sign:
	codesign --force --options runtime --identifier com.krauza.apps.vault-ssh-agent \
		--sign "$(CODESIGN_IDENTITY)" bin/vault-ssh-agent-darwin-arm64 bin/vault-ssh-agent-darwin-amd64

APP := bin/Vault SSH Agent.app

# Build, sign and install as Vault SSH Agent.app (macOS host): in
# ~/Applications, or in /Applications with GLOBAL=1.
install: darwin
	$(MAKE) sign
	bin/vault-ssh-agent-darwin-$(MAC_ARCH) bundle -binary bin/vault-ssh-agent-darwin-$(MAC_ARCH) -out bin
	codesign --force --options runtime --identifier com.krauza.apps.vault-ssh-agent \
		--sign "$(CODESIGN_IDENTITY)" "$(APP)"
	"$(APP)/Contents/MacOS/Vault SSH Agent" install $(if $(GLOBAL),-global)

uninstall:
	"$$HOME/.local/bin/vault-ssh-agent" uninstall

clean:
	rm -rf bin
