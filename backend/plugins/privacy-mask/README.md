# Privacy Mask content plugin

`microdog.privacy-mask` is a standalone `.s2plugin` that masks configured text patterns in supported JSON model requests before forwarding and restores only its own placeholders in JSON or server-sent-event responses. It uses `pkg/masking` and requires host content API v1. It does not make network requests, OCR images, inspect binary/media payloads, or provide model-based PII detection.

## Coverage and trust

Initial supported content paths are the text fields selected by the masking engine for `anthropic`, `responses`, `chat`, `gemini`, and `text`. Images, audio, files, unsupported JSON forms, non-identity content encodings, and unsupported response types are rejected while the capability is active. Pattern coverage is heuristic. A `warn` action intentionally leaves matching text unmasked and is not a privacy guarantee. The host and plugin process handle plaintext; host plugin config and KV are the protected persistence boundaries.

Policy and retention are shared across traffic. Mapping identity is isolated using trusted user ID, API-key ID, and group ID supplied by the host. Each original mapping value is independently AES-GCM encrypted before host KV storage; exact placeholder lookups restore previous-context responses without listing tenant mappings. Storage is bounded by host limits and plugin request/lookup limits. A storage failure blocks processing; plaintext mappings are never persisted.

The policy is deployment-wide, while reversible mappings are scoped separately to each user/API-key/group tuple. For every non-discovery gateway request, the host checks the authoritative database policy and active binding; if that read fails or a replica has stale plugin state, it fails with a safe 503 instead of forwarding unmasked content. Discovery-only requests are not subject to this content policy. The host receives the original ingress request before masking, so existing ingress logging behavior is unchanged; this plugin does not redact host-side request logs. Streaming tool arguments may be buffered until complete JSON is available to preserve nested escaping, within the host and engine's bounded processing limits; requests that exceed those limits fail closed.

Save a configuration once before enabling the plugin. The host encrypts its normalized config, including a generated stable 32-byte Base64 mapping key. The UI holds this key in memory only and retains it automatically; policy updates must not rotate it or prior mappings will no longer be restorable. Choose retention from 1 to 90 days. There is no partial rollout for content processing: enable at 100% only.

## Build an executable

Run commands from `backend/`:

```sh
go build -o build/privacy-mask ./plugins/privacy-mask/cmd/privacy-mask
```

Build a package for the current runtime, with a configured trusted publisher key:

```sh
go run ./plugins/privacy-mask/cmd/packager \
  -binary build/privacy-mask \
  -target linux-amd64 \
  -signing-key /secure/path/publisher-ed25519.key \
  -key-id my-publisher \
  -output build/privacy-mask-linux-amd64.s2plugin
```

The signer reads an Ed25519 PKCS#8 PEM or standard Base64 seed/private key. Configure the corresponding Base64 public key under the same publisher ID in Sub2API `trusted_publishers`. Never put signing private material in source control, a runtime plugin, or an archive. For local development only, explicitly use `-unsigned-dev`; such packages require host `allow_unsigned` and must not be used as production releases. The packager hashes every binary/UI asset, signs the exact manifest bytes, and writes a ZIP package.

A reproducible Makefile flow is available from `backend/`:

```sh
make -f plugins/privacy-mask/Makefile privacy-mask
make -f plugins/privacy-mask/Makefile privacy-mask-package \
  PLUGIN_TARGET=linux-amd64 \
  PLUGIN_SIGNING_KEY=/secure/path/publisher-ed25519.key \
  PLUGIN_KEY_ID=my-publisher
```

`privacy-mask-package-dev` is the unsigned local-development equivalent and is only accepted by hosts configured to allow unsigned packages.

A suitable private/public key pair can be created offline with a secure Ed25519-capable key-management tool. Manage and back up signing keys outside the repository; this package contains no key material.
