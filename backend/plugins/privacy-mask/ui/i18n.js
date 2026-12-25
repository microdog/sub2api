'use strict'

;(() => {
  // English source strings are the keys. Policy values are never passed through this catalog.
  const chinese = {
    'Identifying package build…': '正在识别软件包构建类型…',
    'Protect text with rules and optional privacy models before forwarding it to the model provider.': '在将文本转发给模型提供商之前，使用规则及可选的隐私检测模型保护内容。',
    'Coverage.': '覆盖范围。',
    'Privacy Mask inspects selected text in supported JSON chat, messages, Responses, Gemini, and text requests. Detection is heuristic and covers text only. Sub2API and this plugin are trusted with request content.': 'Privacy Mask 检查受支持的 JSON chat、messages、Responses、Gemini 及 text 请求中选定的文本。检测采用启发式方法，仅覆盖文本。Sub2API 和本插件均可接触请求内容，需要受到信任。',
    'Configuration requires attention.': '配置需要处理。',
    'Privacy Mask configuration': 'Privacy Mask 配置',
    'Detection policy': '检测策略',
    'Credentials and secrets': '凭据与机密',
    'Personal data': '个人数据',
    'Custom data': '自定义数据',
    'Infrastructure': '基础设施',
    'Follow personal data': '跟随个人数据设置',
    'On': '开启',
    'Off': '关闭',
    'Mask hides matches and restores the originals in responses. Warn records hits and leaves values as-is. Block prevents the request from going upstream.': '脱敏会隐藏匹配内容，并在响应中还原原值。警告会记录命中情况并保留原值。阻止会拦截请求，使其无法发送到上游。',
    'The IP and URL patterns are separate from the model kinds. Turning off an individual pattern leaves the corresponding model kind available.': 'IP 和 URL 规则与模型检测类别分别控制。关闭某项规则后，仍可使用相应的模型检测类别。',
    'Bulk action': '批量操作',
    'Choose an action': '选择操作',
    'Mask': '脱敏',
    'Warn': '警告',
    'Block': '阻止',
    'Apply to all kinds': '应用到所有类别',
    'Model detection': '模型检测',
    'Where to run the detectors': '检测器运行位置',
    'Rules only': '仅规则',
    'External · trusted inference service': '外部 · 受信任的推理服务',
    'Internal · plugin CPU': '内部 · 插件 CPU',
    'Models inspect the remaining text. Category switches control which results are used. Set each model’s minimum score here or override it per kind above. Higher thresholds accept fewer matches.': '模型检查剩余文本。类别开关控制采用哪些检测结果。在此设置各模型的最低分数，也可在上方按类别覆盖。阈值越高，采用的匹配越少。',
    'Selected text is sent to your operator’s HTTPS service and may contain personal data and secrets. Rules conceal already masked values first. If a detector is unavailable, requests are held back.': '选定文本会发送至运维人员配置的 HTTPS 服务，其中可能包含个人数据和机密。规则会先隐藏已脱敏的值。检测器不可用时，请求将被拦截。',
    'Minimum score': '最低分数',
    'AstrLink Guard minimum score': 'AstrLink Guard 最低分数',
    'Privacy Filter minimum score': 'Privacy Filter 最低分数',
    'CPU threads per model (0 = automatic)': '每个模型的 CPU 线程数（0 = 自动）',
    'The native build requires Linux amd64 with system glibc. Install the selected weights and native libraries on every plugin host. No text is sent to a separate service. If a detector is unavailable, requests are held back.': '原生构建需要带系统 glibc 的 Linux amd64。在每台插件主机上安装选定的模型权重及原生库。文本在本地处理。检测器不可用时，请求将被拦截。',
    'Pack short fields and batch model windows': '打包短字段并批量处理模型窗口',
    'Each field keeps its own context. Batching can use more device memory and change scores near a threshold. Compare with your workload before enabling it in production.': '每个字段保留独立上下文。批处理可能增加设备内存占用，并改变阈值附近的分数。在生产环境启用前，请使用实际工作负载进行对比。',
    'Inference timeout per request (milliseconds)': '每个请求的推理超时（毫秒）',
    'Custom words and rules': '自定义词语与规则',
    'Protected words': '受保护词语',
    'Words or phrases, one per line': '词语或短语，每行一项',
    'internal project name': '内部项目名称',
    'Ignore case': '忽略大小写',
    'Match whole words': '匹配完整单词',
    'Custom rules': '自定义规则',
    'Use a literal prefix and its following token, or a bounded Go (RE2) expression that consumes text. Rules sharing a kind use the same action.': '使用字面前缀及其后续令牌，或使用能够消耗文本且有长度限制的 Go（RE2）表达式。同一类别的规则使用相同操作。',
    'Add rule': '添加规则',
    'Exclusions': '排除项',
    'Exact values to exclude across all kinds, one per line': '从所有类别中排除的精确值，每行一项',
    'Ignore case for exact values': '精确值忽略大小写',
    'Exceptions': '例外规则',
    'Choose a kind, or leave it blank to cover all kinds. Literal values and Go (RE2) expressions must match the entire detected value.': '选择一个类别，或留空以覆盖所有类别。字面值和 Go（RE2）表达式必须匹配整个检测值。',
    'Add exception': '添加例外规则',
    'Placeholder handling': '占位符处理',
    'Keep the format of recognized API keys': '保留已识别 API 密钥的格式',
    'Attachments': '附件',
    'Reject requests that carry image, file, audio, or video attachments': '拒绝包含图片、文件、音频或视频附件的请求',
    'Attachments are forwarded unchanged by default; text in the same request is still masked. Enabling this rejects the whole request instead, because attachments cannot be inspected or restored.': '默认情况下，附件会原样转发，同一请求中的文本仍会被脱敏。启用此项后，由于无法检查或还原附件内容，整个请求将被拒绝。',
    'Aliases keep the provider prefix and length. They can look like real credentials and trigger secret scanners. Standard placeholders are used by default. Existing aliases and placeholders remain restorable.': '别名保留提供商前缀和长度，外观可能类似真实凭据并触发机密扫描器。默认使用标准占位符。已有别名和占位符仍可还原。',
    'Format preservation applies to supported API-key and named-credential detections. Each supported prefix has character and length requirements, with a maximum of 256 characters. For example, sk-proj- needs at least 20 body characters (27 characters total). Short or unsupported keys, and conflicting overlapping detections, use standard placeholders. Detection still follows the category switches and actions.': '格式保留适用于受支持的 API 密钥及命名凭据检测结果。每种受支持前缀均有字符和长度要求，整体最长为 256 个字符。例如 sk-proj- 的主体至少需要 20 个字符（总长至少 27 个字符）。过短或格式不受支持的密钥，以及存在冲突重叠的检测结果，会使用标准占位符。检测仍遵循类别开关及操作设置。',
    'Use example includes an obviously synthetic sk-proj- key on its own Authorization line. Enable format preservation and keep API keys or named credentials set to Mask to preview an alias. The password uses a standard placeholder. Enable Personal data to include the email address.': '“使用示例”会在独立的 Authorization 行中加入一个明显为合成的 sk-proj- 密钥。启用格式保留，并将 API 密钥或命名凭据的操作保持为脱敏，即可预览别名。密码使用标准占位符。启用个人数据后可同时检测邮箱地址。',
    'Placeholder tag': '占位符标签',
    'Use 1–32 ASCII letters, digits, hyphens, or underscores. The default note uses this tag.': '使用 1–32 个 ASCII 字母、数字、连字符或下划线。默认提示说明会使用此标签。',
    'Inject a placeholder note into the system instructions': '向系统指令注入占位符说明',
    'Injected note': '注入的说明',
    'The note is sent upstream when at least one value is replaced by a standard placeholder.': '至少一个值被标准占位符替换时，此说明会发送到上游。',
    'Detection cache': '检测缓存',
    'Reuse detections for the same user, API key and group': '为同一用户、API 密钥及分组复用检测结果',
    'Off · no cross-request reuse': '关闭 · 每次请求独立检测',
    'Memory · 10 minutes': '内存 · 10 分钟',
    'Memory + shared encrypted storage · 1 hour': '内存 + 共享加密存储 · 1 小时',
    'Memory can reuse rule matches and model predictions. Shared storage additionally keeps encrypted model detections in the host’s Redis across replicas and restarts. Neither stores the input text. Missing or invalid entries require a fresh scan.': '内存可复用规则匹配及模型预测。共享存储还会将加密的模型检测结果保存在宿主 Redis 中，供多个副本及重启后使用。两者均不保存输入文本。缓存条目缺失或无效时会重新扫描。',
    'Encrypted mapping retention': '加密映射保留时间',
    'Days to keep encrypted mappings (1–90)': '加密映射保留天数（1–90）',
    'Mappings are AES-GCM encrypted in host key-value storage. Identity is isolated by user, API key, and group. The stable key is stored only in the host’s encrypted plugin configuration and is preserved automatically. Save this configuration before enabling the plugin.': '映射以 AES-GCM 加密后保存在宿主键值存储中，并按用户、API 密钥和分组隔离身份。稳定密钥仅保存在宿主加密的插件配置内，更新时会自动保留。启用插件前请先保存配置。',
    'Preview': '预览',
    'Checking host support…': '正在检查宿主支持情况…',
    'Check the current draft on a plain-text sample. The sample stays out of the saved configuration. External inference requires confirmation from the host each time.': '使用纯文本样本检查当前草稿。样本不会写入保存的配置。每次使用外部推理均需在宿主确认。',
    'Sample text': '样本文本',
    'Use example': '使用示例',
    'Run preview': '运行预览',
    '{size} / 16,384 bytes': '{size} / 16,384 字节',
    '0 / 16,384 bytes': '0 / 16,384 字节',
    'Preview hits': '预览命中结果',
    'Kind': '类别',
    'Action': '操作',
    'Count': '数量',
    'Warn leaves the matched value as-is unless an overlapping match masks it.': '警告会保留匹配值，但重叠的脱敏匹配可能会将其隐藏。',
    'Transformed text': '处理后的文本',
    'Runtime status': '运行状态',
    'Loading status…': '正在加载状态…',
    'Counters': '计数',
    'Save configuration': '保存配置',
    'Native build · Linux amd64 · System glibc required · Rules, internal CPU, and external inference': '原生构建 · Linux amd64 · 需要系统 glibc · 支持规则、内部 CPU 及外部推理',
    'External-only build · Linux including Alpine · Rules and external inference, no glibc required': '仅外部推理构建 · 支持包括 Alpine 在内的 Linux · 支持规则及外部推理，无需 glibc',
    'Package build could not be identified': '无法识别软件包构建类型',
    'Build information is missing or invalid. Reinstall a complete signed native or external-only package, then reopen this page. Saving is disabled until the package can be identified.': '构建信息缺失或无效。请重新安装完整且已签名的原生或仅外部推理软件包，然后重新打开此页面。识别到软件包之前无法保存。',
    'This package cannot load the saved Internal policy. Reinstall Native on a Linux amd64 gateway with glibc, save External or Rules only, then switch back to this package. Keep the existing mapping key.': '此软件包无法加载已保存的内部推理策略。请在带 glibc 的 Linux amd64 网关上重新安装原生构建，保存为外部推理或仅规则后，再切回此软件包。请保留现有映射密钥。',
    'Enable a kind supported by a selected model in the detection policy, or choose Rules only.': '请在检测策略中启用所选模型支持的类别，或选择仅规则。',
    'The host did not respond in time.': '宿主响应超时。',
    'Configuration UI closed.': '配置界面已关闭。',
    'A valid host session is required. Reopen this page from Sub2API.': '需要有效的宿主会话。请从 Sub2API 重新打开此页面。',
    '{label} may contain up to 256 entries of 1–{limit} bytes each.': '{label}最多可包含 256 项，每项 1–{limit} 字节。',
    'Select an available inference mode.': '请选择可用的推理模式。',
    'Select at least one model.': '请至少选择一个模型。',
    'Minimum scores must be greater than zero and at most one.': '最低分数必须大于 0 且不超过 1。',
    'Inference timeout must be 100–120000 milliseconds.': '推理超时必须为 100–120000 毫秒。',
    'CPU threads must be an integer from 0 to 256.': 'CPU 线程数必须为 0–256 的整数。',
    'Default': '默认',
    'Detection': '检测',
    'Min. score': '最低分数',
    '{label} detection': '{label}检测',
    '{label} action': '{label}操作',
    '{label} minimum model score': '{label}最低模型分数',
    'Built-in pattern': '内置规则',
    '{label} (inactive)': '{label}（未启用）',
    'Custom rule': '自定义规则',
    'No matching rule configured.': '尚未配置匹配规则。',
    'Default (by source)': '默认（按来源）',
    'Default (off)': '默认（关闭）',
    'Default (on)': '默认（开启）',
    'Infrastructure follows personal data and is on.': '基础设施跟随个人数据设置，当前已开启。',
    'Infrastructure follows personal data and is off.': '基础设施跟随个人数据设置，当前已关闭。',
    'Rule {number}': '规则 {number}',
    'Exception {number}': '例外规则 {number}',
    'Remove rule {number}': '删除规则 {number}',
    'Remove exception {number}': '删除例外规则 {number}',
    'Literal prefix': '字面前缀',
    'Literal value': '字面值',
    'e.g. internal_token': '例如 internal_token',
    'All kinds': '所有类别',
    'Go (RE2) expression': 'Go（RE2）表达式',
    'Expression': '表达式',
    'Kind scope': '适用类别',
    'Match type': '匹配方式',
    'Remove': '删除',
    '{entry} kind must start with a letter and contain up to 32 ASCII letters, digits, or underscores.': '{entry}的类别必须以字母开头，且由最多 32 个 ASCII 字母、数字或下划线组成。',
    '{entry} kind must match a built-in kind or a configured custom rule.': '{entry}的类别必须与内置类别或已配置的自定义规则匹配。',
    'Detection kind "{kind}" must match a built-in kind or a configured custom rule.': '检测类别“{kind}”必须与内置类别或已配置的自定义规则匹配。',
    'Action kind "{kind}" must match a built-in kind or a configured custom rule.': '操作类别“{kind}”必须与内置类别或已配置的自定义规则匹配。',
    '{entry} needs a match value of 1–{limit} bytes.': '{entry}的匹配值长度必须为 1–{limit} 字节。',
    'Retention must be an integer from 1 to 90 days.': '保留时间必须为 1–90 天的整数。',
    'Placeholder tag must contain 1–32 ASCII letters, digits, hyphens, or underscores.': '占位符标签必须由 1–32 个 ASCII 字母、数字、连字符或下划线组成。',
    'Placeholder note must be at most 4096 bytes.': '占位符说明最多为 4096 字节。',
    'Placeholder note cannot be empty when injection is enabled.': '启用注入时，占位符说明不能为空。',
    '{label} minimum score must be greater than zero and at most one.': '{label}的最低分数必须大于 0 且不超过 1。',
    'Exact values': '精确值',
    'Configuration must be at most 256 KiB.': '配置最多为 256 KiB。',
    'Preview requires a compatible package configuration.': '预览需要兼容的软件包配置。',
    'Upgrade Sub2API to preview a draft policy here.': '升级 Sub2API 后可在此预览策略草稿。',
    'Draft or sample changed. Run a new preview after the current request finishes.': '草稿或样本已更改。请在当前请求完成后重新运行预览。',
    'The host returned an invalid preview result.': '宿主返回了无效的预览结果。',
    'Blocked by this policy.': '已被当前策略阻止。',
    'Preview complete.': '预览完成。',
    'No matches found.': '未发现匹配项。',
    'Enter a sample of 1–16,384 UTF-8 bytes.': '请输入 1–16,384 个 UTF-8 字节的样本。',
    'Waiting for the host to run the preview…': '正在等待宿主运行预览…',
    'Preview unavailable.': '预览不可用。',
    'Run a new preview for the current draft and sample.': '请为当前草稿及样本重新运行预览。',
    'Ready': '就绪',
    'Unavailable': '不可用',
    'Internal': '内部推理',
    'External': '外部推理',
    'Untested': '尚未测试',
    'Loading': '正在加载',
    'active {count}': '处理中 {count}',
    'completed {count}': '已完成 {count}',
    'blocked {count}': '已阻止 {count}',
    'failed {count}': '失败 {count}',
    'detections {count}': '检测命中 {count}',
    'unresolved placeholders {count}': '未还原占位符 {count}',
    'memory hits {count}': '内存命中 {count}',
    'shared hits {count}': '共享命中 {count}',
    'misses {count}': '未命中 {count}',
    'joined scans {count}': '合并扫描 {count}',
    'Status unavailable.': '状态不可用。',
    'Unable to load configuration.': '无法加载配置。',
    'Preview requires a loaded configuration.': '加载配置后方可预览。',
    'Saving…': '正在保存…',
    'Configuration was not saved.': '配置未保存。',
    'Saved. Testing detection and encrypted storage…': '已保存。正在测试检测及加密存储…',
    'Configuration test failed.': '配置测试失败。',
    'Configuration and encrypted storage test passed.': '配置及加密存储测试通过。',
    'Configuration saved and tested.': '配置已保存并通过测试。',
    'Saved, but the test failed. {error}': '已保存，但测试失败。{error}',
    'API keys': 'API 密钥',
    'Private keys': '私钥',
    'JSON Web Tokens': 'JSON Web 令牌',
    'Passwords': '密码',
    'Tokens and named credentials': '令牌与命名凭据',
    'Wallet private keys': '钱包私钥',
    'Wallet recovery phrases': '钱包助记词',
    'Personal names': '姓名',
    'Email addresses': '电子邮箱',
    'Phone numbers': '电话号码',
    'Postal addresses': '邮政地址',
    'US Social Security numbers': '美国社会安全号码',
    'Chinese identity numbers': '中国身份证号码',
    'Passport numbers': '护照号码',
    'Chinese unified social credit codes': '中国统一社会信用代码',
    'Dates': '日期',
    'Labeled birthdays': '带标签的生日',
    'Account numbers': '账号',
    'Payment cards': '支付卡号',
    'International bank accounts (IBAN)': '国际银行账号（IBAN）',
    'Usernames in home paths': '主目录路径中的用户名',
    'Usernames': '用户名',
    'Hostnames': '主机名',
    'IP addresses (model)': 'IP 地址（模型）',
    'Public IP addresses': '公网 IP 地址',
    'Private and local IP addresses': '私网与本地 IP 地址',
    'MAC addresses': 'MAC 地址',
    'Device serial numbers': '设备序列号',
    'Cloud storage buckets': '云存储桶',
    'URLs (model)': 'URL（模型）',
    'Web URLs': '网页 URL',
    'Privacy masking is ready': '隐私脱敏已就绪',
    'Inference unavailable. Requests that require it are rejected.': '推理不可用。需要推理的请求将被拒绝。',
    'Privacy plugin running. Model readiness has not yet been confirmed.': '隐私插件正在运行，模型就绪状态尚未确认。',
    'Save configuration and connect host mapping storage before enabling privacy masking': '启用隐私脱敏之前，请先保存配置并连接宿主映射存储',
    'Unable to normalize configuration': '无法规范化配置',
    'Host mapping storage broker is required': '需要宿主映射存储代理',
    'Unable to connect host mapping storage': '无法连接宿主映射存储',
    'Apply the model configuration before testing it': '请先应用模型配置，再进行测试',
    'Inference failed. Check the selected models and deployment settings.': '推理失败。请检查所选模型及部署设置。',
    'Host mapping storage is unavailable': '宿主映射存储不可用',
    'Unable to initialize the storage test': '无法初始化存储测试',
    'Encrypted mapping storage round-trip failed': '加密映射存储往返测试失败',
    'Policy validated and encrypted mapping storage round-trip passed': '策略验证及加密映射存储往返测试通过',
    'Model inference and encrypted mapping storage tests passed': '模型推理及加密映射存储测试通过',
    'configuration exceeds the size limit': '配置超出大小限制',
    'configuration must be a JSON object': '配置必须为 JSON 对象',
    'configuration must contain one valid JSON object with supported fields': '配置必须包含一个有效的 JSON 对象，并仅使用受支持字段',
    'choose off, memory or shared detection caching': '请选择关闭、内存或共享检测缓存',
    'mapping retention must be between 1 and 7776000 seconds': '映射保留时间必须在 1–7776000 秒之间',
    'policy is invalid or exceeds a detector, word, rule, or exclusion limit': '策略无效，或超出检测器、词语、规则或排除项的限制',
    'placeholder tag must contain 1–32 ASCII letters, digits, hyphens, or underscores': '占位符标签必须由 1–32 个 ASCII 字母、数字、连字符或下划线组成',
    'placeholder note must be valid UTF-8, contain no NULs, and be at most 4096 bytes': '占位符说明必须为有效 UTF-8，不含 NUL 字符，且最多为 4096 字节',
    'placeholder note cannot be empty when injection is enabled': '启用注入时，占位符说明不能为空',
    'save the plugin configuration once before enabling privacy masking': '启用隐私脱敏之前，请先保存一次插件配置',
    'unable to initialize the mapping key': '无法初始化映射密钥',
    'mapping key must encode exactly 32 bytes in standard Base64': '映射密钥必须为标准 Base64 编码，解码后恰好为 32 字节',
    'the existing mapping key must be preserved when updating policy': '更新策略时必须保留现有映射密钥',
    'choose internal or external inference': '请选择内部或外部推理',
    'internal inference is unavailable in this external-only build': '此仅外部推理构建无法使用内部推理',
    'select AstrLink Guard, Privacy Filter or both': '请选择 AstrLink Guard、Privacy Filter 或两者',
    'enable a category supported by the selected models or choose rules only': '请启用所选模型支持的类别，或选择仅规则',
    'model confidence thresholds must be greater than zero and at most one': '模型置信度阈值必须大于 0 且不超过 1',
    'inference timeout must be between 100 and 120000 milliseconds': '推理超时必须在 100–120000 毫秒之间',
    'set CPU threads only for internal inference, between 0 and 256': '仅内部推理可设置 CPU 线程数，范围为 0–256',
    'invalid inference CA certificate': '推理服务 CA 证书无效',
    'invalid inference service configuration': '推理服务配置无效',
    'mapping storage is unavailable or invalid': '映射存储不可用或无效',
    'Provide a draft and up to 16 KiB of sample text': '请提供配置草稿及最多 16 KiB 的样本文本',
    'Invalid privacy preview configuration': '隐私预览配置无效',
    'Preview unavailable': '预览不可用',
    'Invalid preview placeholder settings': '预览占位符设置无效',
    'External preview requires explicit confirmation': '外部预览需要明确确认',
    'Invalid preview text': '预览文本无效',
    'Preview inference failed': '预览推理失败',
    'Preview exceeds masking limits': '预览超出脱敏限制',
    'Preview result exceeds the output limit': '预览结果超出输出限制',
  }
  let locale = 'en'
  const textBindings = new WeakMap()
  const attributeBindings = new WeakMap()

  function translate(message, values = {}) {
    const template = locale === 'zh' && Object.hasOwn(chinese, message) ? chinese[message] : message
    return template.replace(/\{([a-z]+)\}/g, (match, name) => {
      if (!Object.hasOwn(values, name)) return match
      const value = values[name]
      return String(typeof value === 'function' ? value() : value)
    })
  }

  function renderText(node, binding) {
    const value = binding.before + translate(binding.message, binding.values) + binding.after
    if (node.data !== value) node.data = value
  }

  function text(node, message, values = {}, before = '', after = '') {
    let target = node.nodeType === Node.TEXT_NODE ? node : node.firstChild
    if (!target || target.nodeType !== Node.TEXT_NODE) {
      target = document.createTextNode('')
      node.prepend(target)
    }
    const binding = { message, values, before, after }
    textBindings.set(target, binding)
    renderText(target, binding)
  }

  function attribute(node, name, message, values = {}) {
    let bindings = attributeBindings.get(node)
    if (!bindings) {
      bindings = new Map()
      attributeBindings.set(node, bindings)
    }
    bindings.set(name, { message, values })
    node.setAttribute(name, translate(message, values))
  }

  function scan(root) {
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT)
    while (walker.nextNode()) {
      const node = walker.currentNode
      if (node.parentElement?.closest('script, style, textarea, pre, [data-no-i18n]')) continue
      const message = node.data.trim()
      if (!Object.hasOwn(chinese, message)) continue
      const start = node.data.indexOf(message)
      text(node, message, {}, node.data.slice(0, start), node.data.slice(start + message.length))
    }
    for (const node of root.querySelectorAll('[aria-label], [placeholder], [title]')) {
      for (const name of ['aria-label', 'placeholder', 'title']) {
        const message = node.getAttribute(name)
        if (Object.hasOwn(chinese, message)) attribute(node, name, message)
      }
    }
  }

  function setLocale(value) {
    const next = value === 'zh' ? 'zh' : 'en'
    document.documentElement.lang = next === 'zh' ? 'zh-CN' : 'en'
    if (locale === next) return
    locale = next
    const walker = document.createTreeWalker(document, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT)
    while (walker.nextNode()) {
      const node = walker.currentNode
      const binding = textBindings.get(node)
      if (binding) renderText(node, binding)
      const attributes = attributeBindings.get(node)
      if (attributes) {
        for (const [name, value] of attributes) node.setAttribute(name, translate(value.message, value.values))
      }
    }
  }

  globalThis.privacyMaskI18n = Object.freeze({
    t: translate,
    text,
    attribute,
    scan,
    setLocale,
    get locale() { return locale },
  })
})()
