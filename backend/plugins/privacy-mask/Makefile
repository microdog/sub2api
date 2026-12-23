PLUGIN_DIR := plugins/privacy-mask
PLUGIN_BINARY ?= build/privacy-mask
PLUGIN_PACKAGE ?= build/privacy-mask-linux-amd64.s2plugin
PLUGIN_TARGET ?= linux-amd64
PLUGIN_SIGNING_KEY ?=
PLUGIN_KEY_ID ?=
PLUGIN_TAGS ?=
INFERENCE_BINARY ?= build/privacy-inference
MODEL_ROOT ?= /opt/sub2api/privacy-mask
REMOTE_ROOT ?= /etc/sub2api/privacy-mask
PLUGIN_PKG := github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/plugin
DEVICE ?= cpu
MODELS ?= guard filter

.PHONY: privacy-mask privacy-mask-package privacy-mask-package-dev privacy-inference privacy-models

privacy-mask:
	mkdir -p $(dir $(PLUGIN_BINARY))
	CGO_ENABLED=0 go build -trimpath -tags "$(PLUGIN_TAGS)" \
		-ldflags "-X '$(PLUGIN_PKG).assetRoot=$(MODEL_ROOT)' -X '$(PLUGIN_PKG).remoteRoot=$(REMOTE_ROOT)'" \
		-o $(PLUGIN_BINARY) ./$(PLUGIN_DIR)/cmd/privacy-mask

privacy-inference:
	mkdir -p $(dir $(INFERENCE_BINARY))
	CGO_ENABLED=0 go build -trimpath -o $(INFERENCE_BINARY) ./$(PLUGIN_DIR)/cmd/privacy-inference

privacy-models:
	@set -e; for model in $(MODELS); do \
		case "$$model" in guard|filter) ;; *) echo "invalid model name" >&2; exit 2;; esac; \
		bash "$(PLUGIN_DIR)/native/$$model/install.sh" "$(MODEL_ROOT)" "$(DEVICE)"; \
	done

privacy-mask-package: privacy-mask
	@test -n "$(PLUGIN_SIGNING_KEY)" || (echo "set PLUGIN_SIGNING_KEY to an external Ed25519 key file" >&2; exit 2)
	@test -n "$(PLUGIN_KEY_ID)" || (echo "set PLUGIN_KEY_ID to a configured trusted publisher ID" >&2; exit 2)
	mkdir -p $(dir $(PLUGIN_PACKAGE))
	go run ./$(PLUGIN_DIR)/cmd/packager -binary $(PLUGIN_BINARY) -target $(PLUGIN_TARGET) -signing-key $(PLUGIN_SIGNING_KEY) -key-id $(PLUGIN_KEY_ID) -output $(PLUGIN_PACKAGE)

privacy-mask-package-dev: privacy-mask
	mkdir -p $(dir $(PLUGIN_PACKAGE))
	go run ./$(PLUGIN_DIR)/cmd/packager -binary $(PLUGIN_BINARY) -target $(PLUGIN_TARGET) -unsigned-dev -output $(PLUGIN_PACKAGE)
