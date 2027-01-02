# Privacy Mask content plugin

`microdog.privacy-mask` is a standalone `.s2plugin` that masks configured text patterns in supported JSON model requests before forwarding and restores only its own placeholders in JSON or server-sent-event responses. It uses `pkg/masking` and requires host content API v1. It can use rules alone, run AstrLink Guard and OpenAI Privacy Filter on the plugin CPU, or call a dedicated Linux inference service. It does not inspect binary payloads or perform OCR.

## Coverage and trust

Initial supported content paths are the text fields selected by the masking engine for `anthropic`, `responses`, `chat`, `gemini`, and `text`. Image, file, audio, and video attachment blocks are forwarded unchanged and are not inspected or masked by default; set `policy.attachments` to `reject` to refuse such requests instead. Unsupported JSON forms, non-identity content encodings, and unsupported response types are rejected for requests subject to masking. Pattern coverage is heuristic. A `warn` action intentionally leaves matching text unmasked and is not a privacy guarantee. The host and plugin process handle plaintext; host plugin config and KV are the protected persistence boundaries.

All participating groups share one policy and retention period. Mapping identity is isolated using trusted user ID, API-key ID, and group ID supplied by the host. Each original mapping value is independently AES-GCM encrypted before host KV storage; exact placeholder lookups restore previous-context responses without listing tenant mappings. Storage is bounded by host limits and plugin request/lookup limits. A storage failure blocks processing; plaintext mappings are never persisted.

Anthropic assistant turns that carry a signed thinking block go back to the provider as the model wrote them, which keeps the provider's prompt cache valid. When such a reply passes through, the plugin stores an encrypted record of its text and tool inputs: hashes, plus the position of each placeholder it restored. On later requests, text that matches the record gets those placeholders back and skips rules, model detection, and warn or block actions. **A sensitive value the model itself wrote therefore stays unmasked in that turn, including when the request fails over to another provider.** Edited turns, turns without a signature, and turns whose record is missing, expired, or unreadable are masked like any other text. Records use the mapping retention period and the same user, API-key, and group isolation.

The plugin injects a configurable placeholder note into the upstream system instructions **by default**, but only when a request actually replaces at least one value with a placeholder. The note is appended to an existing protocol system instruction or added as a new one; for raw text requests it is prepended. Requests without replacements, warn-only matches and blocked requests do not receive the note. The default note shows a shortened example using the configured tag and tells the model to copy the full placeholder in replies and tool calls. The `<placeholder_instructions>` tags are part of the editable default, not added to custom notes. Changing the tag updates the default example, not an explicitly saved note. Administrators can edit the note or disable injection. The note itself is sent upstream. Placeholder tags default to `S2API_MASK` and accept 1–32 ASCII letters, digits, hyphens or underscores. Changing the tag affects new placeholders; existing placeholders remain recognizable and restorable.

For each non-discovery gateway request, the host checks the active binding, group selection and saved configuration together. If the database read fails or a group exclusion cannot be verified, the gateway returns 503. Protected traffic also fails closed when a replica has stale plugin state. Discovery-only requests are not subject to this content policy. The host receives the original ingress request before masking, so existing ingress logging behavior is unchanged; this plugin does not redact host-side request logs. Streaming tool arguments may be buffered until complete JSON is available to preserve nested escaping, within the host and engine's bounded processing limits. Response parts that exceed a limit, or that cannot be decoded, are forwarded exactly as the upstream sent them: the answer still reaches the client and any placeholder inside stays visible to it, while the request itself stays masked. Request JSON above the plugin's limit is still rejected with 413 `body_limit`.

Save a configuration once before enabling the plugin. The host encrypts its normalized config, including a generated stable 32-byte Base64 mapping key. The UI holds this key in memory only and retains it automatically; policy updates must not rotate it or prior mappings will no longer be restorable. Choose retention from 1 to 90 days. Content processing runs at 100% for participating groups.

### Choose which groups are protected

In **Admin → Plugins → Privacy Mask → Groups**, search for a Sub2API group and change its switch. The plugin's global enable switch is the master. While it is on, all groups participate by default, including new groups. Ungrouped keys stay protected. The gateway uses the authenticated API key's group, not the upstream account or a fallback group.

**Turning a group off allows anyone who can use it to send unmasked content upstream.** Requests in that group skip masking, inference, placeholder restoration and the plugin's text-only restrictions. Normal gateway access and routing rules still apply. Turning a group off does not delete existing mappings.

Changes apply to new requests; in-flight responses keep their original handling. Choices survive global disable/re-enable and package replacement on the same installation. Uninstalling removes the choices. Upgrade all gateway replicas and reload the admin page before using exclusions: older gateways continue masking every group. No plugin package or worker upgrade is needed for this control.

## Choose a plugin package (Linux)

| Package | Gateway environment | Inference modes |
| --- | --- | --- |
| `privacy-mask-native-linux-amd64.s2plugin` | x86-64 Linux with system glibc | Internal CPU or external HTTPS service |
| `privacy-mask-external-linux-amd64.s2plugin` | Stock Sub2API Alpine image or glibc Linux | External HTTPS service only |

Both packages support rules without inference. The **External** package contains no native model loader, requires no local weights or glibc, and rejects internal-mode configurations. Choose it for Alpine. The external service can run on another machine; the gateway still needs the endpoint and credentials described below. Neither package bundles glibc.

Both variants use the same plugin ID and replace one another. The host preserves the saved configuration and reapplies it before accepting changes. **Before replacing Native with External**, save and test an external or rules-only policy on Native. Disable the plugin, upload the other package, then test and enable it. If an internal policy was left in place, reinstall Native on a glibc gateway to change it first. Do not delete the installation or rotate the mapping key to switch variants.

## What to mask

Version 0.5.0 adds individual detector switches. A group switch turns the group off without forgetting its selections. Existing policies keep their previous behavior: Secrets starts on, Personal data starts off, Infrastructure follows Personal data unless set independently, and Custom is enabled. **All newly added pattern detectors start off**, including when upgrading a policy with personal detection enabled.

| Group | Existing detection | Additional opt-in rules |
| --- | --- | --- |
| Secrets | API keys, private key blocks, JWTs, passwords and named credentials | Wallet private keys and recovery phrases |
| Personal data | Emails, phones, US SSNs, Chinese ID numbers, payment cards; models can also find names, addresses, dates and accounts | Labeled passports and birthdays, IBANs and labeled Chinese unified social credit codes |
| Infrastructure | Model-detected IP addresses and URLs | Usernames in home paths, usernames and hostnames in supported contexts, public or private/local IPs, MAC addresses, device serials, cloud buckets and HTTP(S) URLs |
| Custom | Literal words and administrator-defined prefixes or regular expressions | Optional whole-word matching and case-insensitive matching |

**Choose an action for each kind:** Mask replaces and restores the value, Warn counts it without hiding it, and Block rejects the whole request. Disabling a detector is different from Warn. Independent rules may recognize overlapping text. For example, to leave all IPs alone, disable the model IP category and both IP pattern rules. If an address is inside a URL, the URL category can still mask it. Likewise, turning off the birthday rule does not turn off model detection of dates. A group or category switch controls which results are acted on, not which text a selected model can inspect.

Wallet rules recognize supported prefix and checksum formats, not every possible export. A hex private key needs nearby key context to distinguish it from a hash. Recovery phrases require a cue and a run of English BIP39 words; this is not a checksum test. The IP patterns deliberately exclude documentation ranges and well-known public DNS resolvers. The home-path and bucket rules replace the user or bucket component, not the entire path. The plugin includes the English wordlist notice in `LICENSE.bip39` and adapted Magpie rule notices in `LICENSE.magpie`.

Payment-card rules check the Luhn checksum and support contiguous numbers, four-digit grouping, and American Express 4-6-5 grouping with spaces or hyphens. Labeled birthdays must be valid calendar dates from 1900 through the current local year. Birthday validation is year-based, so later dates within the current year are also included.

### Custom rules and exceptions

Use one word per line. Whole-word matching avoids fragments of identifiers and numbers. A custom rule has a kind (for example, `internal_ticket`) and either a prefix followed by a nonempty value, or a bounded Go regular expression that cannot match an empty string. Actions and switches are by kind; use a distinct name for each independently managed rule family. A custom rule with a built-in kind shares its action and individual switch, but follows the Custom group rather than the built-in detector’s group. You can store up to 256 words, 64 rules, 256 whole-value exclusions and 64 exceptions in a 256 KiB configuration.

An allowlist entry exempts an exact field or detected value. Case-insensitive comparisons are opt-in. For narrower exceptions, select a kind and enter a literal or a regular expression matching the **entire detected value**. A rule such as `ops@[a-z]+\.example` for `email` will not exempt other kinds in the same sentence. Exceptions don't guarantee that another overlapping detection will leave a value intact.

Kind switches, actions and scoped exceptions must name a built-in kind or a kind declared by a custom rule. Disabled kinds and rules remain valid references. Unknown kinds are rejected when saving or loading a configuration. The settings editor discards obsolete switches and actions when saving after a custom rule is removed or renamed. Update or remove exceptions scoped to the old kind. API configurations must also remove obsolete switches and actions.

### Preserve API key format

`policy.keep_key_form` is off by default. When enabled, an unambiguous API key or named credential can be replaced with a deterministic alias of the same byte length, provider prefix and supported syntax. This exposes the provider, length and repeated use. Treat aliases as sensitive text, not working credentials. They can trigger secret scanners. The option does not preserve the original key’s permissions, checksums or every character class.

Supported shapes include common `sk-`, `sk-proj-`, `sk-ant-api03-`, `ghp_`, `github_pat_`, `glpat-`, `AIza`, `hf_`, `sk_live_`, `npm_`, `pypi-` and `SG.` keys. Keys longer than 256 bytes, unsupported formats such as AWS access key IDs or Slack tokens, short keys and ambiguous overlaps use ordinary placeholders. A request with only key aliases does not receive the placeholder note. A mixed request still does.

Aliases restore through the same scoped, encrypted mappings as ordinary placeholders, including across sessions or after disabling this option, until mappings expire. Reading an alias from conversation history does not extend its lifetime. An unrecognized lookalike is not trusted as a replacement in a new request. Do not downgrade a plugin that still needs to restore aliases: older versions recognize only ordinary placeholders.

### Attachments

`policy.attachments` is `pass` by default (also when omitted). Attachment blocks — `image`, `image_url`, `input_image`, `file`, `input_file`, `inline_data`, audio and video blocks in messages, content parts and tool results — are forwarded unchanged, and text in the same request is still masked. Text inside an attachment is not masked and the model can read it, so treat attachments as trusted input.

Set `policy.attachments` to `reject` to refuse any request that carries such a block. The request fails with a 400 `unsupported_content` decision before reaching the model. Multipart and form-encoded bodies are always rejected; only JSON requests can be processed.

### Preview before saving

Preview a sample or enter up to 16 KiB of your own text. This tests the **unsaved** policy on one plain-text field, not a full API request. It shows text and counts by kind and action; blocked previews return counts without a body. Warning-only and unmatched values can be visible. System notes are omitted. Preview placeholders use a fresh key, so do not copy them into conversations.

The gateway runs one preview at a time per replica, with a 45-second deadline. A separate plugin process evaluates the draft without applying it, contacting an LLM provider, writing mappings or reusing detection caches. If no enabled category uses the selected models, choose **Rules only** instead. The sample goes to the gateway. External mode also requires confirmation in the parent admin page before remaining text can go to the configured inference worker. Use synthetic text when possible; keep request body capture off in reverse proxies, inference services and tracing tools. The updated host omits preview and plugin configuration request bodies from admin audits. Preview requires both the updated host and plugin; older hosts can still save settings but should be upgraded before entering sensitive rules. Back up the old configuration before enabling new controls: older plugins do not understand the added settings.

## Model detection (Linux)

The plugin defaults to **Rules only**. Choose **Internal** or **External**, select AstrLink Guard, OpenAI Privacy Filter, or both, and set a minimum score for each. The initial scores are 0.8 and 0.5 respectively. They are not interchangeable calibrations. A category override replaces the selected models’ minimum for that kind, including on cache hits. A score exactly at the minimum qualifies. Clear the override to inherit model defaults. Higher thresholds sacrifice recall. Neither model recognizes every category.

Both modes run exactly the same request selection, policy, threshold, overlap, allowlist and restoration logic. Rules run first. A rule block or invalid structure prevents any model call. The plugin omits excluded whole fields and conceals rule-masked spans and existing placeholders with byte-length-preserving spaces. Warning-only values and allowed substrings inside a larger field can still appear in detector input. Models scan each remaining field separately. Results are combined before replacements; overlapping masks form a single reversible value. Per-kind actions use `person`, `address`, `date`, `email`, `phone`, `account`, `bank_card`, `ip_address`, `url` and `named_secret`. A model block rejects the request before upstream transmission. Model version, quantization, device arithmetic and threshold choice can change detections.

The plugin keeps raw tenant IDs, mapping keys, original-to-placeholder mappings and policy decisions out of the inference protocol. With caching enabled it includes a stable, opaque partition fingerprint. A worker can correlate requests from that partition, but receives no user, API-key or group ID. **External mode sends potentially sensitive text to the operator’s service and its TLS terminator.** Trust and isolate both. Disable body, header, and diagnostic capture on that path, including at the reverse proxy. This is not a hosted inference API. Internal mode does not send text to a second process or download anything during inference.

A model-enabled policy fails closed on load errors, saturation, timeout, invalid spans, missing model results, or a failed connection. Requests needing detection get a generic 503, never an automatic downgrade to rules only or another device. The configured timeout covers all model batches in one request (default 30 seconds, range 100–120000 ms). Cancellation releases the caller; a running native kernel may still finish before its worker becomes available. The plugin allows 16 active sessions including streaming responses, with at most 32 MiB of request JSON. Model-enabled requests may defer up to 16,384 fields and 16,384 rule matches. Each detector batch carries at most 128 separate texts, 4 MiB decoded, and 16,384 spans total; the same span limit applies across all batches of a request.

### Reuse and batching

Equal detector inputs are scanned once per request, after rule matches and old placeholders have been concealed. Every occurrence still counts against the limits and gets its own masking, warning or blocking decision. **Detection cache** (`cache_mode`) controls reuse between requests; it is separate from encrypted placeholder retention.

| Setting | What can be reused |
| --- | --- |
| `off` | No cross-request lookups or writes. Use for an uncached comparison. |
| `memory` (default, including existing policies) | Up to 10 minutes of scoped rule matches for fields of at least 256 bytes, detector results including clean scans, and exact model windows. Concurrent requests for the same detector inputs share work. |
| `shared` | Memory plus encrypted detector results in host KV, usable for up to one hour across plugin restarts and gateway replicas sharing the same Redis database, plugin ID and mapping key. Rule matches and window predictions stay local. |

Reuse is scoped to the authenticated user, API key and group. Keys are keyed digests. Caches do not store field text, token IDs, mappings or masking decisions. Results are validated before reuse; current thresholds, actions and allowlists still apply. Changes to detectors, device, model generation or batching invalidate incompatible predictions. Invalid, missing, expired or unavailable cache entries require real detection, never a clean verdict. Turning reuse off does not delete previously written entries. Memory limits are eviction budgets; expired entries stop serving hits even if not yet evicted.

Allow 16 MiB for rules and 32 MiB for whole-field results per plugin process, plus 32 MiB for Guard and 64 MiB for Filter window results where the models run. These are additional to weights, live requests, native buffers and allocator overhead. The opt-in shared cache uses a separate namespace with 65,536 slots and at most 4 KiB of AES-GCM ciphertext per slot (256 MiB before Redis overhead). Large entries are not shared. A collision evicts an older result, never authorizes a different input. KV work is time- and operation-limited; the host may persist expired ciphertext in snapshots or backups. Size and protect Redis accordingly.

An unchanged history can avoid model calls entirely. For edits, each worker retokenizes the changed field, reuses only identical window inputs, and decodes it again with the current offsets. Inserting text can shift later windows and reduce reuse. Workers rotate between pending scans at window boundaries. Cancellation of one caller does not abandon work another caller needs. Neither a timeout nor an incomplete result allows unscanned text upstream.

**Pack short fields and batch model windows** (`inference.batching`, default `false`) runs multiple independent sequences in one forward pass. No messages are joined with separators. On CPU, Guard's INT8 quantization can depend on other rows: cache reuse in this mode requires the same ordered batch. On all devices, batching can change scores near a threshold, increase peak memory, or cost more than single-row inference. Compare detection quality and latency for your policy and device before enabling it. The passive status counters distinguish memory hits, shared hits, misses and requests joining in-flight work; they contain no text or tenant labels.

### Provision the native runtime

Run these commands from `backend/` on **Linux x86-64 with glibc**. Guard requires glibc 2.28 or newer and libstdc++ with `GLIBCXX_3.4.22`. Use an unprivileged build account, staging into an empty, private directory. Install only the selected models. The native runtime and weights are deliberately **outside** the signed `.s2plugin`. Deploy the staged tree as read-only files from a trusted administrator, not a location writable by the gateway or by customers. Use the same revision, backend and model set on every replica of a pool. Do not replace live shared objects in place; start a new generation with a freshly provisioned tree.

```sh
make -f plugins/privacy-mask/Makefile privacy-models \
  DEVICE=cpu MODEL_ROOT="$PWD/build/privacy-runtime" MODELS='guard filter'
```

Installers use pinned, checksum-verified downloads. The Guard installer provisions [AstrLink Guard](https://huggingface.co/QuantumNous/astrlink-guard/tree/7216b6a3b897ef903d4b1ba367ae6fb95b0fa5e4) and the device runtime. The Filter installer builds [privacy-filter.cpp](https://github.com/localai-org/privacy-filter.cpp/tree/735a6c28607ee82afc3a670383f41b55266a3b9a) with ggml and uses [LocalAI's Q8 GGUF](https://huggingface.co/LocalAI-io/privacy-filter-GGUF/tree/935d86882f4b5dc6e0eef05aae48ae5ba0a82a7a) of [OpenAI Privacy Filter](https://huggingface.co/openai/privacy-filter) (1.64 GB of weights). Allow additional space for build files, native code and inference buffers. Keep upstream licenses and notices with any redistributed assets. The tokenizer and selected native adaptations derive from Magpie under MIT; see the license files in the corresponding directories.

| `DEVICE` | AstrLink Guard | Privacy Filter | Deployment |
| --- | --- | --- | --- |
| `cpu` | ONNX Runtime INT8, optimized graph and runtime CPU kernels | ggml Q8, runtime-selected x86 CPU variant | Internal or external |
| `nvidia` | ONNX Runtime CUDA, FP16 | ggml Vulkan, NVIDIA GPU | External only |
| `intel` | OpenVINO GPU, FP16 | ggml Vulkan, Intel integrated GPU | External only |

The native build needs Bash, curl, tar, SHA-256 utilities, unzip (Guard on Intel), Git, GCC/G++ 11 or newer, CMake 3.21 or newer and Ninja. Guard uses overlapping windows of 510 text tokens; Filter uses overlapping native windows of up to 4,096 tokens. Fields above 131,072 Guard tokens or 128,000 Filter tokens are rejected rather than truncated. GPU workers additionally need the vendor device and drivers accessible to the service account. For Guard on NVIDIA install the matching CUDA 13 libraries and cuDNN 9; on Intel install the Intel compute runtime (NEO OpenCL ICD) and grant access to the render node. An Intel NPU or the Vulkan driver alone is not an OpenCL iGPU runtime. For Filter on either GPU install the Vulkan loader, a working vendor ICD and the Vulkan development libraries. Provide a recent `glslc` on `PATH` at build time, and expose the GPU's PCI information and device nodes. Provision and warm each device before putting it in service. CPU threads are per model, 0 selects up to eight available logical CPUs. One native call at a time runs on each model instance.

### Internal mode

Deploy the CPU runtime tree at `/opt/sub2api/privacy-mask` on **every Sub2API host**. The tree contains `guard/` and/or `filter/`. Install the **Native** plugin on a gateway with glibc and the matching C++ runtime inside its execution environment. A glibc Docker host does not supply those libraries to an Alpine container. Internal inference runs in the plugin itself, not in the gateway binary or a helper executable. Each gateway replica loads its selected models on first use. Budget for two process generations during configuration updates.

### External mode

Provision the runtime on each inference worker, changing `DEVICE` above to the desired backend. Workers need no gateway database, Redis, plugin package or provider credentials. Build the independent service and launch it directly with HTTPS, for example:

```sh
make -f plugins/privacy-mask/Makefile privacy-inference
build/privacy-inference -root /opt/sub2api/privacy-mask -device cpu \
  -models astrlink-guard,privacy-filter -threads 0 -listen 0.0.0.0:8099 \
  -token-file /run/secrets/privacy-token \
  -tls-cert /run/secrets/inference.crt -tls-key /run/secrets/inference.key
```

`-device` is `cpu`, `nvidia` or `intel`; it must match the installed runtime. Use `-models astrlink-guard` or `-models privacy-filter` for a single-model worker. The server loads, validates and warms all selected models before listening. `GET /healthz` checks liveness; route traffic only to replicas returning 200 on `GET /readyz`, which lists the device and models. These probes are unauthenticated; keep them on a private network. SIGTERM stops new admission and drains existing work.

**Upgrade workers before upgrading to plugin 0.4.0.** Rebuild the native Filter runtime with the matching installer, including for internal CPU deployments. Existing pinned weights can be reused. Allow authenticated `HEAD` and `POST /v1/detect` through the proxy. Forward `X-Privacy-Models` on HEAD and return `X-Privacy-Generation` on both methods. HEAD checks that the selected models are available and identifies the deployment, even on a memory or shared cache hit; it sends no text. A miss uses that generation in the POST body. An old worker, stripped header or generation mismatch fails closed. New workers still serve the older POST format. For rollback, restore a compatible saved configuration and plugin before downgrading workers.

For a cluster, use a single HTTPS endpoint balancing across identical workers. Any replica can handle any batch without session affinity. Preserve the `Authorization` header; do not cache, replay, or redirect requests. Keep upstream TLS across untrusted links. If TLS terminates at a trusted local proxy, omit both TLS flags and bind each worker to an explicit loopback or private IP such as `127.0.0.1:8099`. Allow at least 25 MiB of wire body for escaped JSON and a proxy timeout longer than the configured inference deadline. A replica admits four concurrent requests; overloaded replicas reject excess work. Scale gateway capacity separately from inference capacity.

On **each gateway**, provision `/etc/sub2api/privacy-mask/` with files readable by the plugin process, not user-editable through the admin UI:

| File | Contents |
| --- | --- |
| `endpoint` | HTTPS base URL, e.g. `https://privacy.example.net` or `https://proxy.example.net/mask`. The plugin appends `/v1/detect`; strip any prefix at the proxy. |
| `token` | The same randomly generated 32–4096 visible ASCII character token as the worker's `-token-file`, with no `Bearer ` prefix. Restrict permissions. |
| `ca.pem` | Optional private CA certificate bundle. When present it replaces system roots for this endpoint. Hostname and certificate verification are always required. |

No network proxy environment, redirect, or browser-supplied endpoint is used. Restart the plugin generation after changing operator files. Both variants can call the same inference service without model files or GPU access on the gateway. Pass `REMOTE_ROOT` (either variant) or `MODEL_ROOT` (Native only) when building the plugin to pin other absolute runtime paths; the host clears the plugin environment.

`POST /v1/detect` uses `Authorization: Bearer …` and `Content-Type: application/json`. For example, request `{"models":["astrlink-guard"],"texts":["Jane Doe"]}`. A possible response is `{"results":[{"model":"astrlink-guard","spans":[[{"start":0,"end":8,"label":"private_person","score":0.98}]]}]}`. Each requested model must return one ordered span list per text, including an empty list for no match. Offsets are half-open UTF-8 bytes into that text. The client rejects malformed, incomplete, out-of-order or unknown results and never treats an error as a clean scan.

### Inference worker images

The fork publishes Linux amd64 workers in three repositories. Each image contains the service, the selected native runtime, and runtime license notices. Provision the pinned weights separately and mount their tree read-only at `/models`. The service keeps its default root `/opt/sub2api/privacy-mask`. Individual model files there link to `/models/guard` and `/models/filter`, while `guard/<device>` and `filter/lib` remain in the image.

| Device | Image for release `fork/v0.2.32-r1` | Included userspace runtime |
| --- | --- | --- |
| CPU | `ghcr.io/microdog/sub2api-privacy-inference:0.2.32-r1` | CPU ONNX Runtime and portable ggml CPU variants |
| NVIDIA | `ghcr.io/microdog/sub2api-privacy-inference-nvidia:0.2.32-r1` | CUDA 13.0.2, cuDNN 9, GPU ONNX Runtime and the Vulkan loader |
| Intel | `ghcr.io/microdog/sub2api-privacy-inference-intel:0.2.32-r1` | OpenVINO, Intel NEO OpenCL ICD, OpenCL loader and Mesa Vulkan drivers |

#### Provision the model mount

Run the following from `backend/` as the unprivileged account that owns the staging directory. Choose the commands for the worker device. These download the checksum-pinned tokenizer, weights and model licenses and require Bash, curl and GNU coreutils. The Filter weights alone use approximately 1.64 GB.

```sh
# CPU worker
bash plugins/privacy-mask/native/guard/install.sh --weights-only "$PWD/build/privacy-models-cpu" cpu
bash plugins/privacy-mask/native/filter/install.sh --weights-only "$PWD/build/privacy-models-cpu" cpu

# NVIDIA worker
bash plugins/privacy-mask/native/guard/install.sh --weights-only "$PWD/build/privacy-models-nvidia" nvidia
bash plugins/privacy-mask/native/filter/install.sh --weights-only "$PWD/build/privacy-models-nvidia" nvidia

# Intel worker
bash plugins/privacy-mask/native/guard/install.sh --weights-only "$PWD/build/privacy-models-intel" intel
bash plugins/privacy-mask/native/filter/install.sh --weights-only "$PWD/build/privacy-models-intel" intel
```

Have the administrator deploy each selected tree to its corresponding `/srv/sub2api/privacy-models-{cpu,nvidia,intel}` directory. Give UID/GID `65532:65532` read and directory-traversal access and keep the tree administrator-owned. CPU Guard needs `guard/tokenizer.json`, `guard/model_int8.onnx`, `guard/model_int8.onnx_data` and `guard/astrlink-LICENSE`. Both GPU variants need `guard/tokenizer.json`, `guard/model_fp16_static512.onnx` and `guard/astrlink-LICENSE`. Filter needs `filter/privacy-filter-q8.gguf` and `filter/LICENSE-model-Apache-2.0` on every device. The GPU Guard weights are shared between Intel and NVIDIA, and Filter uses the same pinned Q8 file on all devices.

For operator-managed native deployments, both installers also accept `--runtime-only ROOT DEVICE`, which provisions the immutable library tree. Invoke them with `ROOT DEVICE` to retain the combined local provisioning path used by `make privacy-models`. Help and invalid-argument checks finish before any downloads. Model files are SHA-256 checked during provisioning and again by the detector before readiness.

#### Launch a worker

Provision `/srv/sub2api/privacy-secrets/token`, `/srv/sub2api/privacy-secrets/inference.crt` and `/srv/sub2api/privacy-secrets/inference.key` with access for UID/GID `65532:65532`. The token file contains a randomly generated 32–4096 character visible-ASCII bearer token, optionally followed by a newline. The certificate must cover the DNS name configured on the gateways. Keep the parent directory administrator-owned and restrict token and private-key reads to the service. Credentials enter the service through these mounted files.

The following commands serve HTTPS on host loopback port 8099. A trusted ingress can forward to it, or an operator can publish on an explicitly chosen private interface for direct access. Configure the gateway endpoint and trust files as described under External mode. Each image runs as UID/GID `65532:65532`. `/tmp` provides bounded writable space for driver caches while the container root and model tree stay read-only.

```sh
# CPU
docker run --rm --name privacy-inference-cpu \
  --read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
  --pids-limit=256 --tmpfs /tmp:rw,nosuid,nodev,size=512m,mode=1777 \
  --mount type=bind,src=/srv/sub2api/privacy-models-cpu,dst=/models,readonly \
  --mount type=bind,src=/srv/sub2api/privacy-secrets,dst=/run/secrets,readonly \
  -p 127.0.0.1:8099:8099 \
  ghcr.io/microdog/sub2api-privacy-inference:0.2.32-r1 \
  -root /opt/sub2api/privacy-mask -device cpu \
  -models astrlink-guard,privacy-filter -threads 0 -listen 0.0.0.0:8099 \
  -token-file /run/secrets/token \
  -tls-cert /run/secrets/inference.crt -tls-key /run/secrets/inference.key

# NVIDIA; choose one physical GPU so CUDA device 0 and Vulkan use the same GPU.
docker run --rm --name privacy-inference-nvidia --gpus device=0 \
  -e NVIDIA_DRIVER_CAPABILITIES=compute,utility,graphics \
  --read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
  --pids-limit=256 --tmpfs /tmp:rw,nosuid,nodev,size=512m,mode=1777 \
  --mount type=bind,src=/srv/sub2api/privacy-models-nvidia,dst=/models,readonly \
  --mount type=bind,src=/srv/sub2api/privacy-secrets,dst=/run/secrets,readonly \
  -p 127.0.0.1:8099:8099 \
  ghcr.io/microdog/sub2api-privacy-inference-nvidia:0.2.32-r1 \
  -root /opt/sub2api/privacy-mask -device nvidia \
  -models astrlink-guard,privacy-filter -threads 0 -listen 0.0.0.0:8099 \
  -token-file /run/secrets/token \
  -tls-cert /run/secrets/inference.crt -tls-key /run/secrets/inference.key

# Intel; select the render node belonging to the integrated Intel GPU.
render_node=/dev/dri/renderD128
render_gid=$(stat -c %g "$render_node")
docker run --rm --name privacy-inference-intel \
  --device "$render_node:$render_node" --group-add "$render_gid" \
  --read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
  --pids-limit=256 --tmpfs /tmp:rw,nosuid,nodev,size=512m,mode=1777 \
  --mount type=bind,src=/srv/sub2api/privacy-models-intel,dst=/models,readonly \
  --mount type=bind,src=/srv/sub2api/privacy-secrets,dst=/run/secrets,readonly \
  -p 127.0.0.1:8099:8099 \
  ghcr.io/microdog/sub2api-privacy-inference-intel:0.2.32-r1 \
  -root /opt/sub2api/privacy-mask -device intel \
  -models astrlink-guard,privacy-filter -threads 0 -listen 0.0.0.0:8099 \
  -token-file /run/secrets/token \
  -tls-cert /run/secrets/inference.crt -tls-key /run/secrets/inference.key
```

Use `-models astrlink-guard` or `-models privacy-filter` and provision only the corresponding model directory for a single-model worker. `docker run --rm IMAGE -help` prints the service flags without model or credential mounts. Image default execution also prints help. A plain-HTTP backend behind a trusted local TLS proxy must use `-listen` with an explicit private or loopback IP as described above. Wildcard listening uses the TLS flags in these examples.

The NVIDIA host needs a CUDA 13 compatible Linux driver, normally branch 580 or newer, and NVIDIA Container Toolkit configured for Docker. Its `graphics` capability exposes the vendor Vulkan ICD in addition to the `compute` CUDA libraries. The selected GPU must support both CUDA 13 and the pinned ggml Vulkan backend. The Intel host needs a working i915/xe kernel driver, firmware and a supported integrated GPU. Its OpenVINO path selects `GPU.0` and requires the Intel NEO OpenCL runtime, while Filter selects an Intel integrated Vulkan device by PCI vendor `0x8086`. The image uses Ubuntu 24.04 driver packages, so the GPU must be supported by those packaged NEO and Mesa versions. Hardware requiring a newer userspace stack needs a rebuilt worker with compatible packages. Keep PCI sysfs visible read-only for Filter's physical-vendor verification. The device and group flags above provide access under Docker's standard capability and seccomp settings. [NVIDIA container capabilities](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/docker-specialized.html) · [Intel GPU system requirements](https://docs.openvino.ai/2026/about-openvino/release-notes-openvino/system-requirements.html)

#### Build images from source

Run from the repository root with BuildKit. `DEVICE` and `--target` must match. Release workers support `linux/amd64`.

```sh
docker buildx build --platform linux/amd64 --build-arg DEVICE=cpu --target cpu \
  -f backend/plugins/privacy-mask/Dockerfile.inference -t privacy-inference:cpu --load .
docker buildx build --platform linux/amd64 --build-arg DEVICE=nvidia --target nvidia \
  -f backend/plugins/privacy-mask/Dockerfile.inference -t privacy-inference:nvidia --load .
docker buildx build --platform linux/amd64 --build-arg DEVICE=intel --target intel \
  -f backend/plugins/privacy-mask/Dockerfile.inference -t privacy-inference:intel --load .
```

Build stages invoke the checksum-pinned installers with `--runtime-only`. CPU builds install their own userspace dependencies, while GPU builds add the Vulkan shader compiler and loader headers. The builder uses Ubuntu 24.04 GCC 13, CMake and Ninja, portable x86-64 compiler flags, and pinned Vulkan/SPIR-V headers. CMake and nested builds default to two jobs through `CMAKE_BUILD_PARALLEL_LEVEL`, which is also a build argument. Each Vulkan shader generator runs one compiler process, keeping hosted-runner CPU and memory use bounded by that concurrency. Each selected target checks the installed shared-library dependencies and runs `privacy-inference -help` as the service user before export. Loading models and exercising GPU hardware requires an operator-provisioned worker.

Root `LICENSE`, GPLv3 `COPYING`, and `backend/pkg/masking/LICENSE.magpie` are installed under `/usr/share/doc/privacy-inference/`. Guard attribution notices accompany them. Native dependency licenses and third-party notices stay beside `guard/<device>` and `filter/`. The CUDA image also retains NVIDIA's base-image license notices, and distribution package notices remain under `/usr/share/doc/`. Retain the model license files with the mounted weights and the corresponding source and license notices when redistributing a worker.

### Activation and recovery

Save and test on a disabled installation first. Saving writes the policy **before** the active test, which performs synthetic inference and an encrypted storage round trip. The host limits a configuration test to 30 seconds, including cold start. Passive status does not send text or start inference. On activation, the first real request may wait for warm-up. If a test fails, fix provisioning and retest, or explicitly save the previous working policy. A failed test does not roll back the save. Keep the original mapping key across upgrades and mode switches.

### Diagnose failures

The plugin writes structured JSON events to stderr; the host forwards them into
the gateway log as `plugin_log` records with the `plugin`, `stream` and
`message` fields. Failure events use `privacy_request_denied` with a `reason`
such as `storage_unavailable`, `inference_unavailable`,
`unsupported_content`, `body_limit`, `policy_blocked` or `config_missing`, and
`privacy_process_failed` for stream or protocol errors.
`privacy_inference_failed` reports a failed model inference call from both the
plugin and the standalone worker. The plugin logs `source` (`request` or
`preview`), a `reason` such as `generation_check_failed`, `generation_invalid`,
`model_load_failed`, `model_session_missing`, `model_session_closed`,
`invalid_text`, `predict_failed`, `prediction_limit`, `timeout`, `canceled` or
`unknown`, and, when a cause exists, a bounded single-line `detail`. The worker
logs `status` and a `reason` such as `unauthorized`, `draining`,
`admission_limit`, `invalid_request`, `models_unsupported`,
`generation_mismatch`, `scan_failed` (with a bounded `detail`), `scan_timeout`,
`scan_canceled`, `invalid_results` or `encode_failed`. A `scan_failed` detail
names the failing model and the failure class after the engine message:
`token_limit`, `span_limit`, `invalid_output`, `model_closed`, `canceled`,
`timeout` or `native`. Failed responses also name their reason in the
`X-Privacy-Failure` header (`scan_failed:<model>:<class>` for a failed scan),
and the plugin appends that value to its own `predict_failed` or
`generation_check_failed` detail, so the plugin log records why inference
failed without reading the worker log. Detail contains only
local transport or engine error text, never request or response content. A
host-canceled stream —
the client disconnected, including right after the terminal response event —
is logged as `privacy_process_canceled` at info level and counted as `canceled`
in the plugin status, not as a failure. `privacy_response_degraded`
with a `parts` count reports response parts that were forwarded without
restoration because they were too large or could not be decoded; those parts
keep their placeholders instead of failing the response.
`privacy_turn_records_unavailable` reports signed-turn records that could not be
loaded or saved; those turns are masked again, which can cost a provider cache
miss but does not fail the request. Logs contain metadata
only; request text, originals and mapping values are never logged. Set
`PRIVACY_MASK_LOG_LEVEL=debug` for debug events. The gateway also logs rejected
requests as `content_processing_failed` with the path, status, error type and an
internal `reason` code (for example `plugin_denied:privacy_unavailable` or
`stream_recv:Unavailable`); the reason is diagnostic only and never sent to
clients.

For a complete local gateway, mock upstream and unsigned development package,
use the stack in `deploy/privacy-mask-local/` (see its README).

### Measure a deployment

From `backend/`, use a private model root and the desired device. The opt-in test exercises real plugin streams and native models, checks restored output and compares cached masking with uncached results. It uses an in-memory host KV fixture, not production Redis. GPUs run through a local authenticated HTTPS service. Set `PRIVACY_HISTORY_EXTERNAL=1` to exercise that path on CPU too.

```sh
PRIVACY_TEST_ROOT="$PWD/build/privacy-runtime" PRIVACY_TEST_DEVICE=cpu \
  PRIVACY_HISTORY_MODEL=astrlink-guard PRIVACY_HISTORY_RUNS=3 \
  go test -count=1 -v -run '^TestNativeHistoryWorkloads$' ./plugins/privacy-mask/internal/plugin
```

Choose `astrlink-guard` or `privacy-filter`. The small default workload covers cold, replay, a fresh plugin instance, append, a line edit, eight simultaneous callers and short messages with batching off/on. `PRIVACY_HISTORY_FULL=1` uses approximately 500K tokens of distinct generated history, a 2K-word append and 256 short fields. Token counts depend on the tokenizer; a cold scan must still fit the configured deadline. Allow sufficient test timeout and memory for two plugin instances. Measurements include request latency, actual dispatches and text tokens including repeated overlap, unique input bytes reused at the plugin, aggregate model queue time and process peak RSS (not device memory). Increase the run count for meaningful percentiles.

## Build the packages

From `backend/`, build both signed Linux x86-64 packages into `build/`:

```sh
make -f plugins/privacy-mask/Makefile privacy-mask-packages \
  PLUGIN_SIGNING_KEY=/secure/path/publisher-ed25519.key \
  PLUGIN_KEY_ID=my-publisher
```

For one package use `privacy-mask-package PLUGIN_VARIANT=external` or `privacy-mask-package PLUGIN_VARIANT=native` with the same signing options. The single-package default is Native. Use `privacy-mask` instead to build just the executable. External also supports `PLUGIN_TARGET=linux-arm64`. The packager checks the executable's target and loader requirements, hashes every runtime and UI asset, and signs the exact manifest bytes. Install only the package matching the gateway architecture.

The signer reads an Ed25519 PKCS#8 PEM or standard Base64 seed/private key. Configure the corresponding Base64 public key under the same publisher ID in Sub2API `trusted_publishers`. Never put signing private material in source control, a runtime plugin, or an archive.

For local development only, `privacy-mask-packages-dev` builds both unsigned `-dev.s2plugin` archives without signing options. `privacy-mask-package-dev` builds one. These require `allow_unsigned` and must not be used in production. To exercise installation and the real plugin process on a compatible host:

```sh
make -f plugins/privacy-mask/Makefile privacy-mask-packages-dev
SUB2API_TEST_MASK_PLUGIN_PACKAGE="$PWD/build/privacy-mask-external-linux-amd64-dev.s2plugin" \
  go test -count=1 -run '^TestContentPluginRealProcessIntegration$' ./internal/service
```

The test uses rules by default. Set `SUB2API_TEST_MASK_INFERENCE=external` with a provisioned service or `SUB2API_TEST_MASK_INFERENCE=internal` with the Native package and both CPU models to exercise inference.

A suitable private/public key pair can be created offline with a secure Ed25519-capable key-management tool. Manage and back up signing keys outside the repository; this package contains no key material.
