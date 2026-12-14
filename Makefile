GO ?= go
export GOWORK := off
BUILD = GO="$(GO)" sh packaging/build.sh
ARCHES = amd64 arm64
BINARIES = $(addprefix clamav-gui-linux-,$(ARCHES))
SCREENSHOTS = img/desktop.png img/scan.png img/options.png img/custom.png img/progress.png img/paused.png img/limits.png img/protection.png img/onaccess.png img/controls.png img/updates.png img/download.png img/settings.png img/shortcuts.png img/install.png img/integrity.png img/lists.png img/verification.png img/result.png img/activity.png img/warning.png img/events.png img/journal.png img/review.png img/watch-options.png img/system-vault.png img/processes.png img/process-results.png img/evidence.png img/activity-settings.png

.PHONY: build test verify release install

build: verify
	$(BUILD) "$$($(GO) env GOARCH)" clamav-gui

verify:
	$(GO) mod download
	$(GO) mod verify

test: verify
	$(GO) vet ./...
	$(GO) test -race ./...

release: verify
	mkdir -p dist
	GO="$(GO)" sh packaging/notices.sh > dist/THIRD_PARTY_LICENSES.txt
	set -e; for arch in $(ARCHES); do \
		name=clamav-gui-linux-$$arch; \
		$(BUILD) $$arch dist/$$name; \
		tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --mode=u+rwX,go+rX,go-w \
			-czf dist/$$name.tar.gz LICENSE README.md SECURITY.md $(SCREENSHOTS) \
			-C dist $$name THIRD_PARTY_LICENSES.txt; \
	done
	set -e; cd dist; sums=$$(mktemp .SHA256SUMS.XXXXXXXX); \
		trap 'rm -f "$$sums"' EXIT; \
		sha256sum $(BINARIES) $(addsuffix .tar.gz,$(BINARIES)) > "$$sums"; \
		sha256sum --strict -c "$$sums"; \
		chmod 644 "$$sums"; mv -f "$$sums" SHA256SUMS

install: build
	install -Dm755 clamav-gui "$$HOME/.local/bin/clamav-gui"
	"$$HOME/.local/bin/clamav-gui" --install-shortcuts
