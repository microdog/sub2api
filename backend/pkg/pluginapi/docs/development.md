# 插件开发指南

## 稳定边界

宿主支持传输能力 `openai.oauth.outbound_transport.v1` 和内容能力 `gateway.content_processor.v1`。每个包声明一个能力，两种能力可同时运行。传输插件负责实际上游 HTTP/TLS 连接。内容插件在上游调用前完整处理请求体，并在下游输出前处理 JSON 或 SSE 响应。Sub2API 负责账号选择、OAuth Token 生命周期、协议处理、用量统计和计费。

插件不应修改 API Key 路径，也不应自行刷新或持久化 OAuth Token。

## 推荐结构

```text
plugin/
├── cmd/<plugin>/main.go
├── internal/config/
├── internal/transport/
├── ui/index.html
├── ui/assets/
├── tools/packager/
├── manifest.source.json
└── README.md
```

传输插件入口调用 `pluginv1.Serve`，内容插件入口调用 `pluginv1.ServeContent`。配置解析和能力实现放入独立包，以便独立进行单元测试。

## 运行时方法

| 方法 | 要求 |
|---|---|
| `GetInfo` | ID、版本、协议和能力必须与清单一致 |
| `Health` | 返回进程是否可以接受新请求，不执行昂贵探测 |
| `ValidateConfig` | 严格解析并返回完整规范化 JSON |
| `ApplyConfig` | 原子应用配置；失败时保留旧配置 |
| `TestConfig` | 验证当前环境和已保存配置，返回简短诊断 |
| `Preview` | 内容插件可选。使用配置草稿处理单段样本文本，不保存配置或映射；不支持时返回 `Unimplemented` |
| `Forward` | 双向流式传输请求与原始 HTTP 响应 |

请求帧顺序：`start`、零到多个 `body_chunk`、`body_end`。响应帧顺序：`start`、零到多个 `body_chunk`、`end`。不能继续处理的错误使用 `error` 帧。

`request_sent` 必须如实表示请求是否可能已经到达上游。值为 `true` 时宿主禁止自动切换账号重放；只有能确认尚未调用上游 Transport 时才能返回 `false`。

## 内容流

内容服务实现共用生命周期 RPC 和 `Process`，返回 `content_api_version=1` 及唯一的内容能力标识。宿主先核验 GetInfo 并初始化 HostService，再校验和应用已保存配置，最后以 Health 判定就绪。Health 应反映配置及宿主依赖的实际可用状态。清单声明 `content_api: 1`，范围使用 `*/*`。`transport_api: 1` 可保留，内容版本独立协商。

请求顺序为 `start`、`body_chunk*`、`body_end`，插件完整转换后发送 `prepared_body_chunk*` 和 `decision`。每个块最大 64 KiB，转换结果受 `max_body_bytes` 限制。随后每次 `response_start`、`response_chunk`、`response_flush` 都以 `response_ack` 应答，响应结束时通过 `finished` 完成。详细帧及会话规则见 SDK README 的内容处理能力一节。

宿主根据认证 API Key 所属分组决定是否发起 `Process`。分组选择不属于插件配置，也不会在已有流中途生效。将请求状态绑定 stream context。认证用户、API Key 和组共同构成映射隔离范围。命中摘要仅包含分类及次数。错误描述使用固定安全文本。

预览与处理真实请求相互独立。宿主在临时进程中核验 `GetInfo` 后直接调用 `Preview`，不初始化宿主服务，也不调用 `ApplyConfig`。插件须自行校验草稿，不得复用生产映射密钥或缓存样本；仅在 `allow_external` 为真时才可将样本交给外部检测服务。阻断时只返回命中摘要。接口限额与前端确认流程见 [UI Bridge](ui-bridge.md)。

## 配置

- JSON 字段统一使用 `snake_case`。
- 拒绝未知字段、非法范围和受保护请求头。
- 默认配置必须完整，空对象应规范化为所有默认字段。
- 保存时由插件先验证和应用，再由宿主加密写入数据库。
- 数据库写入失败时宿主会尝试恢复旧配置，插件必须允许重复应用。
- 内容插件启用前必须保存配置。生成的映射密钥包含在规范化配置中，由宿主加密持久化。后续校验应保持已保存配置稳定，实例恢复时宿主校验规范化结果与持久化配置一致。

## 资源管理

- 复用 HTTP Transport 和连接池，不要为每个请求创建新连接池。
- 配置切换后关闭旧空闲连接。
- 使用 stream context 取消 DNS、连接、上传和响应读取。
- 始终关闭上游响应体。
- 不在插件内无限缓存按账号区分的客户端。

## 最低测试集

- 配置默认值、未知字段、边界值和深复制。
- 插件身份及协议版本。
- 请求体分块、无请求体、固定 Content-Length。
- 响应状态、重复请求头、流式响应和响应读取错误。
- 上下文取消、插件退出和超时。
- 代理开启与禁用。
- 包哈希、签名、路径穿越和目标平台运行时。
- UI Bridge 加载、保存、测试、错误和超时。

发布前还应使用真实构建包运行宿主的插件进程集成测试。
