# UI Bridge v1

## 加载方式

宿主为每次打开配置页创建短时 UI 会话：

```text
/api/v1/plugin-ui/<asset-token>/index.html#bridge_token=<bridge-token>
```

资源 Token 用于读取包内 `ui/` 文件，Bridge Token 只存在于 URL fragment，不会发送到服务器。iframe 使用 `sandbox="allow-scripts"`，不授予 `allow-same-origin`。

UI 只能加载包内、已在清单声明的资源。CSP 禁止外部网络连接、表单提交和外部 frame。

## 消息信封

UI 到宿主：

```json
{
  "source": "sub2api-plugin-ui",
  "bridge_token": "TOKEN",
  "type": "config.load",
  "request_id": "UNIQUE_ID"
}
```

宿主到 UI：

```json
{
  "source": "sub2api-plugin-host",
  "bridge_token": "TOKEN",
  "request_id": "UNIQUE_ID",
  "ok": true
}
```

## 方法

| `type` | UI 参数 | 成功响应 |
|---|---|---|
| `sub2api.plugin.ready` | 无 | 无响应 |
| `config.load` | 可选一个 `MessagePort` | `config`、可选顶层 `locale`，支持内容预览的宿主另有顶层 `content_preview: true` |
| `content.preview` | `config` 对象、`text` 字符串 | `result`（`{text, blocked, hits: [{kind, action, count}]}`） |
| `config.save` | `config` 对象 | 规范化后的 `config` |
| `config.test` | 无 | `result` |
| `plugin.status` | 无 | `result`（`Health`：`{healthy, message, status_json}`） |
| `ui.resize` | `height` | 无响应 |
| `ui.notify` | `level`、`message` | 无响应 |

`config.test` 在 v1 中测试已保存配置（需二次验证，可产生副作用）。UI 若要测试当前表单，应先调用 `config.save`。

`content.preview` 通过现有 `request()` 通道发送当前草稿与样本文本，每个请求必须向父页面转移恰好一个 `MessagePort`，响应只通过该端口返回。宿主返回 `{ok:true,result:{text,blocked,hits}}`，失败返回 `{ok:false,error}`。所有结果字段始终存在，无命中时 `hits` 为 `[]`，阻断时 `text` 为空字符串。配置对象最大 256 KiB，非空 UTF-8 样本最大 16 KiB。HTTP 请求体最大 512 KiB，结果文本最大 256 KiB，命中摘要最多 128 项，每项计数不超过 16384。

宿主映射到 `POST /api/v1/admin/plugins/:id/preview`，执行与配置测试相同的管理员认证、合规确认和二次验证。插件 ID 由父页面绑定的安装记录确定。iframe 只能提供 `config` 与 `text`，授权凭据和 `allow_external` 由已认证父页面管理。每次向外部检测服务发送样本都必须先获得明确确认，父页面随后仅为该次请求设置 `allow_external: true`。

预览在独立临时内容插件进程中调用可选的 `ContentPlugin.Preview` RPC，草稿不保存，不调用配置应用或测试，不发布处理流量，也不提供宿主持久化服务。HTTP 与 RPC 超时为 45 秒，前端网络超时为 50 秒，父页面 Bridge 请求超时为 110 秒，插件 UI 请求超时为 115 秒。父页面须忽略插件切换、弹窗关闭或新预览发出前启动的过期响应。预览响应带有 `Cache-Control: no-store`，预览和配置保存的请求体不进入审计记录，错误只包含静态说明，原始结果不通过通知广播。

只有 `config.load` 成功信封顶层的 `content_preview: true` 表示宿主支持该通道。旧宿主未声明支持时，配置加载、保存和测试继续使用现有方法，预览界面显示简短升级说明。旧内容插件对可选 RPC 返回 `Unimplemented` 时，宿主返回静态升级说明。协议版本与 UI Bridge 版本保持 v1。

`plugin.status` 是只读运行时状态通道：无副作用、免二次验证、不弹宿主提示，供状态面板轮询。它映射到插件 `Health`，`result.status_json` 是插件自定义的不透明 JSON 快照。带状态展示的插件应使用它，而不是把 `config.test` 当作状态轮询。

## 界面语言

宿主在返回 `config.load.result` 时读取当前界面语言。响应可包含顶层 `locale`，值为 `"en"` 或 `"zh"`，成功和失败均可携带。此字段独立于 `config`。字段缺失或取值未知时，插件界面使用英文。

插件可在发送 `config.load` 时创建 `MessageChannel`，先监听本地端口，再通过 `parent.postMessage` 向父页面转移另一个端口。支持该通道的宿主在此端口返回配置响应，并在当前配置弹窗打开期间通过同一个端口发送语言变更。插件应保留端口至页面卸载，同时继续接收旧宿主通过窗口发送的配置响应。未转移端口时，配置响应使用原有窗口通道。宿主在会话关闭、替换或 iframe 重新加载时关闭端口。

宿主发送的 `ui.locale` 消息格式如下。

```json
{
  "source": "sub2api-plugin-host",
  "bridge_token": "TOKEN",
  "type": "ui.locale",
  "locale": "zh"
}
```

插件仅接受从发送给父页面的专用端口收到的 `ui.locale`，并校验消息来源标识、非空且与当前会话一致的 Bridge Token，以及语言枚举值。此事件无需请求 ID。更新界面文案时保留配置草稿和当前会话。语言事件只携带以上字段。

## 必须执行的校验

UI 接收窗口响应时必须验证 `event.source === parent`。所有请求的响应均须验证消息来源标识、Bridge Token、消息类型和等待中的 `request_id`。每个请求必须有超时和卸载清理。

宿主不会向 iframe 提供管理员 Token。插件 UI 不得尝试访问管理 API、Cookie、父页面 DOM 或浏览器存储中的宿主数据。
