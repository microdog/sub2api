import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import PluginsView from '../PluginsView.vue'
import BaseDialog from '@/components/common/BaseDialog.vue'
import ConfirmDialog from '@/components/common/ConfirmDialog.vue'
import { StepUpCancelledError, type StepUpController } from '@/composables/useStepUp'
import type { PluginUISession } from '@/api/admin'

enableAutoUnmount(afterEach)

const {
  listPlugins,
  uploadPlugin,
  enablePlugin,
  getPluginConfig,
  savePluginConfig,
  testPluginConfig,
  previewPlugin,
  createUISession,
  stepUpRun,
  showError,
  showSuccess,
  showInfo,
} = vi.hoisted(() => ({
  listPlugins: vi.fn(),
  uploadPlugin: vi.fn(),
  enablePlugin: vi.fn(),
  getPluginConfig: vi.fn(),
  savePluginConfig: vi.fn(),
  testPluginConfig: vi.fn(),
  previewPlugin: vi.fn(),
  createUISession: vi.fn(),
  stepUpRun: vi.fn((action: () => Promise<unknown>) => action()),
  showError: vi.fn(),
  showSuccess: vi.fn(),
  showInfo: vi.fn(),
}))

vi.mock('@/api/admin', () => ({
  adminAPI: {
    plugins: {
      list: listPlugins,
      upload: uploadPlugin,
      enable: enablePlugin,
      disable: vi.fn(),
      remove: vi.fn(),
      getConfig: getPluginConfig,
      saveConfig: savePluginConfig,
      preview: previewPlugin,
      test: testPluginConfig,
      createUISession,
    },
  },
}))

vi.mock('@/stores', () => ({
  useAppStore: () => ({
    showError,
    showSuccess,
    showInfo,
  }),
}))

vi.mock('@/composables/useStepUp', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/composables/useStepUp')>()),
  useStepUp: () => ({ run: stepUpRun }),
}))

vi.mock('vue-i18n', async (importOriginal) => ({
  ...(await importOriginal<typeof import('vue-i18n')>()),
  useI18n: () => ({ t: (key: string) => key }),
}))

const plugin = {
  id: 7,
  plugin_key: 'local.test.transport',
  name: 'Test Transport',
  version: '1.0.0',
  description: '',
  author: 'test',
  manifest: {
    schema_version: 1,
    id: 'local.test.transport',
    name: 'Test Transport',
    version: '1.0.0',
    requires: {
      sub2api: '>=0.1.0',
      plugin_protocol: 1,
      transport_api: 1,
      ui_bridge: 1,
    },
    capabilities: [],
    ui: { entrypoint: 'ui/index.html' },
  },
  binary_sha256: 'a'.repeat(64),
  signature_status: 'trusted' as const,
  state: 'disabled' as const,
  last_error: '',
  installed_at: '2026-08-22T00:00:00Z',
  updated_at: '2026-08-22T00:00:00Z',
  bindings: [
    {
      id: 1,
      plugin_id: 7,
      capability: 'openai.oauth.outbound_transport.v1',
      platform: 'openai',
      account_type: 'oauth',
      enabled: false,
      rollout_percent: 100,
    },
  ],
  compatibility: {
    compatible: true,
    tested: true,
    status: 'compatible' as const,
    message: '',
    current_sub2api_version: '0.1.0',
    required_sub2api_version: '>=0.1.0',
    recommended_sub2api_version: '0.1.0',
    plugin_protocol: 1,
    transport_api: 1,
    ui_bridge: 1,
  },
  runtime_healthy: false,
  runtime_message: '',
}

const contentPlugin = {
  ...plugin,
  id: 9,
  plugin_key: 'microdog.privacy-mask',
  name: 'Privacy Mask',
  bindings: [
    {
      ...plugin.bindings[0],
      id: 2,
      plugin_id: 9,
      capability: 'gateway.content_processor.v1',
      platform: '*',
      account_type: '*',
      rollout_percent: 100,
    },
  ],
}

function mountView(attachTo?: HTMLElement) {
  return mount(PluginsView, {
    attachTo,
    global: {
      stubs: {
        AppLayout: { template: '<div><slot /></div>' },
        BaseDialog: { template: '<div><slot /></div>' },
        Icon: true,
        TotpStepUpDialog: true,
      },
    },
  })
}

describe('管理员插件页二次验证', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    stepUpRun.mockImplementation((action: () => Promise<unknown>) => action())
    listPlugins.mockResolvedValue([plugin])
    uploadPlugin.mockResolvedValue(plugin)
    enablePlugin.mockResolvedValue(plugin)
    savePluginConfig.mockResolvedValue({ enabled: true })
    createUISession.mockResolvedValue({
      url: '/api/v1/plugin-ui/token/index.html#bridge_token=bridge',
      bridge_token: 'bridge',
      ui_bridge_version: 1,
      expires_at: '2026-08-22T01:00:00Z',
    })
  })

  it('启用插件通过 step-up 控制器执行', async () => {
    const wrapper = mountView()
    await flushPromises()

    const button = wrapper.findAll('button').find((item) => item.text().includes('admin.plugins.enable'))
    expect(button).toBeDefined()
    await button!.trigger('click')
    await flushPromises()

    expect(stepUpRun).toHaveBeenCalledTimes(1)
    expect(enablePlugin).toHaveBeenCalledWith(7, 100, false)
  })

  it('always enables content processors at 100 percent and disables rollout adjustment', async () => {
    listPlugins.mockResolvedValue([contentPlugin])
    const wrapper = mountView()
    await flushPromises()

    const rollout = wrapper.get('input[type="range"]')
    expect((rollout.element as HTMLInputElement).value).toBe('100')
    expect(rollout.attributes('disabled')).toBeDefined()

    const button = wrapper.findAll('button').find((item) => item.text().includes('admin.plugins.enable'))
    expect(button).toBeDefined()
    await button!.trigger('click')
    await flushPromises()

    expect(enablePlugin).toHaveBeenCalledWith(9, 100, false)
  })

  it.each([7, 8])('keeps the latest session when reopening configuration for plugin %s', async (id) => {
    let resolveOld!: (session: PluginUISession) => void
    createUISession.mockReturnValueOnce(new Promise<PluginUISession>((resolve) => { resolveOld = resolve }))
    listPlugins.mockResolvedValue([plugin, { ...plugin, id: 8, name: 'Other Transport' }])
    const wrapper = mountView()
    await flushPromises()
    const buttons = wrapper.findAll('button').filter(item => item.text() === 'admin.plugins.configure')
    await buttons[0].trigger('click')
    wrapper.getComponent(BaseDialog).vm.$emit('close')
    await buttons[id === 7 ? 0 : 1].trigger('click')
    await flushPromises()
    const currentURL = wrapper.get('iframe').attributes('src')

    resolveOld({ url: '/obsolete-session', bridge_token: 'old', ui_bridge_version: 1, expires_at: '' })
    await flushPromises()
    expect(wrapper.get('iframe').attributes('src')).toBe(currentURL)
  })

  it('ignores an old session error while the reopened configuration is loading', async () => {
    let rejectOld!: (error: Error) => void
    let resolveCurrent!: (session: PluginUISession) => void
    createUISession
      .mockReturnValueOnce(new Promise((_, reject) => { rejectOld = reject }))
      .mockReturnValueOnce(new Promise<PluginUISession>((resolve) => { resolveCurrent = resolve }))
    const wrapper = mountView()
    await flushPromises()
    const button = wrapper.findAll('button').find(item => item.text() === 'admin.plugins.configure')!
    await button.trigger('click')
    wrapper.getComponent(BaseDialog).vm.$emit('close')
    await button.trigger('click')
    rejectOld(new Error('obsolete failure'))
    await flushPromises()

    expect(wrapper.text()).not.toContain('obsolete failure')
    expect(wrapper.text()).toContain('admin.plugins.loadingUI')
    resolveCurrent({ url: '/current-session', bridge_token: 'current', ui_bridge_version: 1, expires_at: '' })
    await flushPromises()
    await wrapper.get('iframe').trigger('load')
    expect(wrapper.get('iframe').attributes('src')).toBe('/current-session')
    expect(wrapper.text()).not.toContain('admin.plugins.loadingUI')
  })

  it('does not restore a session after the configuration dialog closes', async () => {
    let resolveSession!: (session: PluginUISession) => void
    createUISession.mockReturnValueOnce(new Promise<PluginUISession>((resolve) => { resolveSession = resolve }))
    const wrapper = mountView()
    await flushPromises()
    await wrapper.findAll('button').find(item => item.text() === 'admin.plugins.configure')!.trigger('click')
    wrapper.getComponent(BaseDialog).vm.$emit('close')
    resolveSession({ url: '/closed-session', bridge_token: 'old', ui_bridge_version: 1, expires_at: '' })
    await flushPromises()
    expect(wrapper.find('iframe').exists()).toBe(false)
  })

  it('上传插件通过 step-up 控制器执行', async () => {
    const wrapper = mountView()
    await flushPromises()
    const input = wrapper.get('input[type="file"]')
    Object.defineProperty(input.element, 'files', {
      configurable: true,
      value: [new File(['plugin'], 'transport.s2plugin', { type: 'application/zip' })],
    })

    await input.trigger('change')
    await flushPromises()

    expect(stepUpRun).toHaveBeenCalledTimes(1)
    expect(uploadPlugin).toHaveBeenCalledTimes(1)
  })
})

const previewResult = { text: '<masked>', blocked: false, hits: [{ kind: 'email', action: 'mask', count: 1 }] }
const externalDraft = { inference: { mode: 'external' } }
const requestPorts: MessageChannel[] = []

function previewMessagePort() {
  const channel = new MessageChannel()
  requestPorts.push(channel)
  return {
    port: channel.port1,
    recipient: channel.port2,
    post: vi.spyOn(channel.port1, 'postMessage'),
    close: vi.spyOn(channel.port1, 'close'),
  }
}

function sendBridgeMessage(frame: Window, data: Record<string, unknown>, options: MessageEventInit = {}) {
  window.dispatchEvent(new MessageEvent('message', {
    source: frame,
    origin: 'null',
    ...options,
    data: {
      source: 'sub2api-plugin-ui',
      bridge_token: 'bridge',
      request_id: 'request',
      ...data,
    },
  }))
}

function requestPreview(frame: Window, port: MessagePort, data: Record<string, unknown> = {}) {
  sendBridgeMessage(frame, { type: 'content.preview', config: {}, text: 'sample', ...data }, { ports: [port] })
}

function deferredPreview() {
  let resolve!: (result: typeof previewResult) => void
  const promise = new Promise<typeof previewResult>((done) => { resolve = done })
  return { promise, resolve }
}

describe('plugin UI bridge', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    stepUpRun.mockImplementation((action: () => Promise<unknown>) => action())
    getPluginConfig.mockResolvedValue({})
    savePluginConfig.mockResolvedValue({ enabled: true })
    testPluginConfig.mockResolvedValue({ success: true, message: 'ok', latency_ms: 1 })
    previewPlugin.mockResolvedValue(previewResult)
    listPlugins.mockResolvedValue([contentPlugin, { ...contentPlugin, id: 10, name: 'Other content plugin' }])
    createUISession.mockResolvedValue({
      url: 'about:blank',
      bridge_token: 'bridge',
      ui_bridge_version: 1,
      expires_at: '',
    })
  })

  afterEach(() => {
    for (const channel of requestPorts.splice(0)) {
      channel.port1.close()
      channel.port2.close()
    }
    vi.restoreAllMocks()
    vi.useRealTimers()
  })

  async function openContentPlugin() {
    const wrapper = mountView(document.body)
    await flushPromises()
    const buttons = wrapper.findAll('button').filter(button => button.text() === 'admin.plugins.configure')
    await buttons[0].trigger('click')
    await flushPromises()
    const iframe = wrapper.get('iframe')
    await iframe.trigger('load')
    return { wrapper, buttons, iframe, frame: iframe.element.contentWindow! }
  }

  describe.each([
    { type: 'config.save', api: savePluginConfig, result: { enabled: true } },
    { type: 'config.test', api: testPluginConfig, result: { success: false, message: 'Test failed', latency_ms: 1 } },
  ])('$type', ({ type, api, result }) => {
    async function useRealStepUp() {
      const { useStepUp } = await vi.importActual<{ useStepUp: () => StepUpController }>(
        '@/composables/useStepUp',
      )
      const controller = useStepUp()
      stepUpRun.mockImplementationOnce(controller.run)
      return controller
    }

    it.each(['close', 'replace'])('does not retry after %s while awaiting TOTP', async (invalidation) => {
      const controller = await useRealStepUp()
      api.mockRejectedValueOnce({ code: 'STEP_UP_REQUIRED' })
      const { wrapper, buttons, frame } = await openContentPlugin()
      const post = vi.spyOn(frame, 'postMessage')
      sendBridgeMessage(frame, { type, config: { enabled: true } })
      await flushPromises()
      expect(controller.visible.value).toBe(true)
      expect(api).toHaveBeenCalledTimes(1)

      wrapper.getComponent(BaseDialog).vm.$emit('close')
      if (invalidation === 'replace') await buttons[1].trigger('click')
      await flushPromises()
      expect(wrapper.find('iframe').exists()).toBe(invalidation === 'replace')

      controller.onVerified()
      await flushPromises()

      expect(api).toHaveBeenCalledTimes(1)
      expect(post).not.toHaveBeenCalled()
      expect(showSuccess).not.toHaveBeenCalled()
      expect(showError).not.toHaveBeenCalled()
    })

    it('discards a late API result after iframe navigation', async () => {
      let resolveResult!: (value: typeof result) => void
      api.mockReturnValueOnce(new Promise<typeof result>((resolve) => { resolveResult = resolve }))
      const { iframe, frame } = await openContentPlugin()
      const post = vi.spyOn(frame, 'postMessage')
      sendBridgeMessage(frame, { type, config: { enabled: true } })
      expect(api).toHaveBeenCalledTimes(1)

      await iframe.trigger('load')
      resolveResult(result)
      await flushPromises()

      expect(post).not.toHaveBeenCalled()
      expect(showSuccess).not.toHaveBeenCalled()
      expect(showError).not.toHaveBeenCalled()
    })

    it.each(['STEP_UP_REQUIRED', 'STEP_UP_TOTP_NOT_ENABLED'])('discards a late %s after closing', async (code) => {
      const controller = await useRealStepUp()
      let rejectAction!: (error: { code: string }) => void
      api.mockReturnValueOnce(new Promise((_, reject) => { rejectAction = reject }))
      const { wrapper, frame } = await openContentPlugin()
      const post = vi.spyOn(frame, 'postMessage')
      sendBridgeMessage(frame, { type, config: { enabled: true } })
      expect(api).toHaveBeenCalledTimes(1)

      wrapper.getComponent(BaseDialog).vm.$emit('close')
      rejectAction({ code })
      await flushPromises()

      expect(controller.visible.value).toBe(false)
      expect(post).not.toHaveBeenCalled()
      expect(showError).not.toHaveBeenCalled()
    })
  })

  it('advertises preview through config.load without changing the config payload', async () => {
    const { frame } = await openContentPlugin()
    const post = vi.spyOn(frame, 'postMessage')
    sendBridgeMessage(frame, { type: 'config.load' })
    await flushPromises()

    expect(post).toHaveBeenCalledWith({
      source: 'sub2api-plugin-host', bridge_token: 'bridge', request_id: 'request',
      type: 'config.load.result', ok: true, config: {}, content_preview: true,
    }, '*')
  })

  it('waits for localized parent consent and delivers the result only to the requesting document', async () => {
    const { wrapper, frame } = await openContentPlugin()
    const { port, recipient, close } = previewMessagePort()
    const postWindow = vi.spyOn(frame, 'postMessage')
    const reply = new Promise<unknown>(resolve => {
      recipient.onmessage = (event) => resolve(event.data)
    })
    requestPreview(frame, port, { config: externalDraft, plugin_id: 10, allow_external: true })
    await flushPromises()

    expect(stepUpRun).not.toHaveBeenCalled()
    expect(previewPlugin).not.toHaveBeenCalled()
    const dialog = wrapper.getComponent(ConfirmDialog)
    expect(dialog.props('title')).toBe('admin.plugins.previewExternalTitle')
    expect(dialog.props('message')).toBe('admin.plugins.previewExternalMessage')
    dialog.vm.$emit('confirm')
    await expect(reply).resolves.toEqual({
      source: 'sub2api-plugin-host', bridge_token: 'bridge', request_id: 'request',
      type: 'content.preview.result', ok: true, result: previewResult,
    })

    expect(stepUpRun).toHaveBeenCalledTimes(1)
    expect(previewPlugin).toHaveBeenCalledWith(9, {
      config: externalDraft, text: 'sample', allow_external: true,
    }, expect.any(AbortSignal))
    expect(close).toHaveBeenCalledTimes(1)
    expect(postWindow).not.toHaveBeenCalled()
    expect(wrapper.text()).not.toContain(previewResult.text)
    expect(showSuccess).not.toHaveBeenCalled()
    expect(showInfo).not.toHaveBeenCalled()
  })

  it('rejects cancellation before step-up or API use despite iframe authorization fields', async () => {
    const { wrapper, frame } = await openContentPlugin()
    const { port, post } = previewMessagePort()
    requestPreview(frame, port, { config: { Inference: { Mode: 'external' } }, allow_external: true })
    await flushPromises()
    wrapper.getComponent(ConfirmDialog).vm.$emit('cancel')
    await flushPromises()

    expect(stepUpRun).not.toHaveBeenCalled()
    expect(previewPlugin).not.toHaveBeenCalled()
    expect(post).toHaveBeenCalledWith(expect.objectContaining({ ok: false, error: 'common.cancel' }))
    expect(showError).not.toHaveBeenCalled()
  })

  it('does not use iframe authority or reveal server errors for a local preview', async () => {
    previewPlugin.mockRejectedValueOnce(new Error('server echoed the private sample'))
    const { wrapper, frame } = await openContentPlugin()
    const { port, post } = previewMessagePort()
    requestPreview(frame, port, { allow_external: true, plugin_id: 10 })
    await flushPromises()

    expect(wrapper.findComponent(ConfirmDialog).exists()).toBe(false)
    expect(previewPlugin).toHaveBeenCalledWith(9, {
      config: {}, text: 'sample', allow_external: false,
    }, expect.any(AbortSignal))
    expect(post).toHaveBeenCalledWith(expect.objectContaining({
      ok: false, error: 'admin.plugins.previewFailed',
    }))
    expect(showError).not.toHaveBeenCalled()
  })

  it('returns a static cancellation when step-up is dismissed', async () => {
    stepUpRun.mockRejectedValueOnce(new StepUpCancelledError())
    const { frame } = await openContentPlugin()
    const { port, post } = previewMessagePort()
    requestPreview(frame, port)
    await flushPromises()

    expect(previewPlugin).not.toHaveBeenCalled()
    expect(post).toHaveBeenCalledWith(expect.objectContaining({ ok: false, error: 'common.cancel' }))
    expect(showError).not.toHaveBeenCalled()
  })

  it.each([
    { text: '' },
    { text: 'é'.repeat(8_193) },
    { config: [] },
    { config: { words: ['é'.repeat(131_072)] } },
  ])('rejects an invalid or oversized preview input before using the API (%#)', async (data) => {
    const { frame } = await openContentPlugin()
    const { port, post } = previewMessagePort()
    requestPreview(frame, port, data)
    await flushPromises()

    expect(stepUpRun).not.toHaveBeenCalled()
    expect(post).toHaveBeenCalledWith(expect.objectContaining({
      ok: false, error: 'admin.plugins.previewInvalid',
    }))
  })

  it('ignores unknown authors and requests without a dedicated response port', async () => {
    const { wrapper, frame } = await openContentPlugin()
    const { port, post } = previewMessagePort()
    const data = { type: 'content.preview', config: externalDraft, text: 'sample' }
    sendBridgeMessage(frame, data, { source: window, ports: [port] })
    sendBridgeMessage(frame, data, { origin: window.location.origin, ports: [port] })
    sendBridgeMessage(frame, { ...data, bridge_token: 'stale' }, { ports: [port] })
    sendBridgeMessage(frame, { ...data, source: 'other-ui' }, { ports: [port] })
    sendBridgeMessage(frame, data)
    await flushPromises()

    expect(wrapper.findComponent(ConfirmDialog).exists()).toBe(false)
    expect(previewPlugin).not.toHaveBeenCalled()
    expect(post).not.toHaveBeenCalled()
  })

  it.each(['reload', 'reopen', 'timeout'])('discards stale and duplicate responses on %s with a reused ID', async (reason) => {
    if (reason === 'timeout') vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'performance'] })
    const { wrapper, buttons, iframe, frame } = await openContentPlugin()
    const first = deferredPreview()
    const second = deferredPreview()
    previewPlugin.mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise)
    const original = previewMessagePort()
    const duplicate = previewMessagePort()
    const current = previewMessagePort()
    requestPreview(frame, original.port, { text: 'original' })
    requestPreview(frame, duplicate.port, { text: 'duplicate' })
    expect(previewPlugin).toHaveBeenCalledTimes(1)
    expect(duplicate.close).toHaveBeenCalledTimes(1)
    const originalSignal = previewPlugin.mock.calls[0][2] as AbortSignal

    if (reason === 'timeout') {
      vi.advanceTimersByTime(110_000)
    } else if (reason === 'reload') {
      await iframe.trigger('load')
    } else {
      wrapper.getComponent(BaseDialog).vm.$emit('close')
      await buttons[1].trigger('click')
      await flushPromises()
      await wrapper.get('iframe').trigger('load')
    }
    expect(originalSignal.aborted).toBe(true)
    expect(original.close).toHaveBeenCalledTimes(1)
    const activeFrame = wrapper.get('iframe').element.contentWindow!
    requestPreview(activeFrame, current.port, { text: 'current' })
    expect(previewPlugin).toHaveBeenLastCalledWith(reason === 'reopen' ? 10 : 9, {
      config: {}, text: 'current', allow_external: false,
    }, expect.any(AbortSignal))

    first.resolve({ ...previewResult, text: 'stale result' })
    await flushPromises()
    expect(original.post).not.toHaveBeenCalled()
    expect(duplicate.post).not.toHaveBeenCalled()
    expect(current.post).not.toHaveBeenCalled()
    second.resolve(previewResult)
    await flushPromises()
    expect(current.post).toHaveBeenCalledTimes(1)
    expect(current.post).toHaveBeenCalledWith(expect.objectContaining({ ok: true, result: previewResult }))
  })

  it('dismisses outstanding consent on navigation', async () => {
    const { wrapper, iframe, frame } = await openContentPlugin()
    const { port, post, close } = previewMessagePort()
    requestPreview(frame, port, { config: externalDraft })
    await flushPromises()
    expect(wrapper.getComponent(ConfirmDialog).props('show')).toBe(true)

    await iframe.trigger('load')
    await flushPromises()

    expect(wrapper.findComponent(ConfirmDialog).exists()).toBe(false)
    expect(previewPlugin).not.toHaveBeenCalled()
    expect(post).not.toHaveBeenCalled()
    expect(close).toHaveBeenCalledTimes(1)
  })

  it('never submits a deferred step-up action after its frame closes', async () => {
    let resumeStepUp!: () => void
    stepUpRun.mockImplementationOnce((action) => new Promise((resolve, reject) => {
      resumeStepUp = () => { void Promise.resolve().then(action).then(resolve, reject) }
    }))
    const { wrapper, frame } = await openContentPlugin()
    const { port, post, close } = previewMessagePort()
    requestPreview(frame, port, { config: externalDraft })
    await flushPromises()
    wrapper.getComponent(ConfirmDialog).vm.$emit('confirm')
    await flushPromises()
    expect(stepUpRun).toHaveBeenCalledTimes(1)

    wrapper.getComponent(BaseDialog).vm.$emit('close')
    resumeStepUp()
    await flushPromises()

    expect(previewPlugin).not.toHaveBeenCalled()
    expect(post).not.toHaveBeenCalled()
    expect(close).toHaveBeenCalledTimes(1)
  })
})
