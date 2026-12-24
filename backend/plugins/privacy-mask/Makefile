PLUGIN_DIR := plugins/privacy-mask
PLUGIN_VARIANT ?= native
PLUGIN_TARGET ?= linux-amd64
PLUGIN_BUILD_DIR ?= build
PLUGIN_BINARY ?= $(PLUGIN_BUILD_DIR)/privacy-mask-$(PLUGIN_VARIANT)-$(PLUGIN_TARGET)
PLUGIN_PACKAGE ?= $(PLUGIN_BINARY)$(if $(filter %-dev,$@),-dev).s2plugin
PLUGIN_SIGNING_KEY ?=
PLUGIN_KEY_ID ?=
INFERENCE_BINARY ?= build/privacy-inference
MODEL_ROOT ?= /opt/sub2api/privacy-mask
REMOTE_ROOT ?= /etc/sub2api/privacy-mask
PLUGIN_PKG := github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/plugin
DEVICE ?= cpu
MODELS ?= guard filter

ifneq ($(strip $(PLUGIN_TAGS)),)
$(error Use PLUGIN_VARIANT=external instead of PLUGIN_TAGS=privacy_portable)
endif

ifeq ($(PLUGIN_VARIANT),native)
ifneq ($(PLUGIN_TARGET),linux-amd64)
$(error Native inference requires PLUGIN_TARGET=linux-amd64)
endif
# Do not let the build host implicitly select musl for the purego loader.
plugin_ldflags := -I /lib64/ld-linux-x86-64.so.2 -X '$(PLUGIN_PKG).assetRoot=$(MODEL_ROOT)'
else ifeq ($(PLUGIN_VARIANT),external)
ifeq ($(filter linux-amd64 linux-arm64,$(PLUGIN_TARGET)),)
$(error External inference requires PLUGIN_TARGET=linux-amd64 or linux-arm64)
endif
plugin_tags := privacy_portable
else
$(error PLUGIN_VARIANT must be native or external)
endif
plugin_ldflags += -X '$(PLUGIN_PKG).remoteRoot=$(REMOTE_ROOT)'

.PHONY: privacy-mask privacy-mask-package privacy-mask-package-dev privacy-mask-packages privacy-mask-packages-dev privacy-inference privacy-models

privacy-mask:
	mkdir -p "$(dir $(PLUGIN_BINARY))"
	CGO_ENABLED=0 GOOS=linux GOARCH=$(patsubst linux-%,%,$(PLUGIN_TARGET)) go build -trimpath -tags "$(plugin_tags)" \
		-ldflags "$(plugin_ldflags)" -o "$(PLUGIN_BINARY)" ./$(PLUGIN_DIR)/cmd/privacy-mask

privacy-inference:
	mkdir -p $(dir $(INFERENCE_BINARY))
	CGO_ENABLED=0 go build -trimpath -o $(INFERENCE_BINARY) ./$(PLUGIN_DIR)/cmd/privacy-inference

privacy-models:
	@set -e; for model in $(MODELS); do \
		case "$$model" in guard|filter) ;; *) echo "invalid model name" >&2; exit 2;; esac; \
		bash "$(PLUGIN_DIR)/native/$$model/install.sh" "$(MODEL_ROOT)" "$(DEVICE)"; \
	done

privacy-mask-package: signing_flags = -signing-key "$(PLUGIN_SIGNING_KEY)" -key-id "$(PLUGIN_KEY_ID)"
privacy-mask-package-dev: signing_flags = -unsigned-dev
privacy-mask-package privacy-mask-package-dev: privacy-mask
	CGO_ENABLED=0 go run -tags privacy_portable ./$(PLUGIN_DIR)/cmd/packager \
		-binary "$(PLUGIN_BINARY)" -target "$(PLUGIN_TARGET)" $(signing_flags) -output "$(PLUGIN_PACKAGE)"

privacy-mask-packages privacy-mask-packages-dev:
	@case "$(origin PLUGIN_BINARY):$(origin PLUGIN_PACKAGE)" in file:file) ;; *) echo "Set PLUGIN_BUILD_DIR, not a shared file path, when building both variants" >&2; exit 2;; esac
	$(MAKE) -f $(PLUGIN_DIR)/Makefile $(subst packages,package,$@) PLUGIN_VARIANT=native
	$(MAKE) -f $(PLUGIN_DIR)/Makefile $(subst packages,package,$@) PLUGIN_VARIANT=external
