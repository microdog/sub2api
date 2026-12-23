PLUGIN_DIR := plugins/privacy-mask
PLUGIN_BINARY ?= build/privacy-mask
PLUGIN_PACKAGE ?= build/privacy-mask-linux-amd64.s2plugin
PLUGIN_TARGET ?= linux-amd64
PLUGIN_SIGNING_KEY ?=
PLUGIN_KEY_ID ?=

.PHONY: privacy-mask privacy-mask-package privacy-mask-package-dev

privacy-mask:
	mkdir -p $(dir $(PLUGIN_BINARY))
	go build -o $(PLUGIN_BINARY) ./$(PLUGIN_DIR)/cmd/privacy-mask

privacy-mask-package: privacy-mask
	@test -n "$(PLUGIN_SIGNING_KEY)" || (echo "set PLUGIN_SIGNING_KEY to an external Ed25519 key file" >&2; exit 2)
	@test -n "$(PLUGIN_KEY_ID)" || (echo "set PLUGIN_KEY_ID to a configured trusted publisher ID" >&2; exit 2)
	mkdir -p $(dir $(PLUGIN_PACKAGE))
	go run ./$(PLUGIN_DIR)/cmd/packager -binary $(PLUGIN_BINARY) -target $(PLUGIN_TARGET) -signing-key $(PLUGIN_SIGNING_KEY) -key-id $(PLUGIN_KEY_ID) -output $(PLUGIN_PACKAGE)

privacy-mask-package-dev: privacy-mask
	mkdir -p $(dir $(PLUGIN_PACKAGE))
	go run ./$(PLUGIN_DIR)/cmd/packager -binary $(PLUGIN_BINARY) -target $(PLUGIN_TARGET) -unsigned-dev -output $(PLUGIN_PACKAGE)
