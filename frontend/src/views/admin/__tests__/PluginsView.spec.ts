import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ref } from 'vue'

import PluginsView from '../PluginsView.vue'
import BaseDialog from '@/components/common/BaseDialog.vue'
import ConfirmDialog from '@/components/common/ConfirmDialog.vue'
import { StepUpCancelledError, useStepUp, type StepUpController } from '@/composables/useStepUp'
import type { PluginUISession } from '@/api/admin'

enableAutoUnmount(afterEach)

const {
  listPlugins,
  listPluginGroups,
  setPluginGroupEnabled,
  uploadPlugin,
  enablePlugin,
  getPluginConfig,
  savePluginConfig,
  testPluginConfig,
  previewPlugin,
  createUISession,
  getPluginStatus,
  stepUpRun,
  showError,
  showSuccess,
  showInfo,
} = vi.hoisted(() => ({
  listPlugins: vi.fn(),
  listPluginGroups: vi.fn(),
  setPluginGroupEnabled: vi.fn(),
  uploadPlugin: vi.fn(),
  enablePlugin: vi.fn(),
  getPluginConfig: vi.fn(),
  savePluginConfig: vi.fn(),
  testPluginConfig: vi.fn(),
  previewPlugin: vi.fn(),
  createUISession: vi.fn(),
  getPluginStatus: vi.fn(() => Promise.resolve({ healthy: false, message: '' })),
  stepUpRun: vi.fn((action: () => Promise<unknown>) => action()),
  showError: vi.fn(),
  showSuccess: vi.fn(),
  showInfo: vi.fn(),
}))

vi.mock('@/api/admin', () => ({
  adminAPI: {
    plugins: {
      list: listPlugins,
      listGroups: listPluginGroups,
      setGroupEnabled: setPluginGroupEnabled,
      upload: uploadPlugin,
      enable: enablePlugin,
      disable: vi.fn(),
      remove: vi.fn(),
      getConfig: getPluginConfig,
      saveConfig: savePluginConfig,
      preview: previewPlugin,
      test: testPluginConfig,
      status: getPluginStatus,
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

vi.mock('@/composables/useStepUp', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/composables/useStepUp')>()
  return {
    ...actual,
    useStepUp: vi.fn(() => ({ ...actual.useStepUp(), run: stepUpRun })),
  }
})

const locale = ref('en')

vi.mock('vue-i18n', async (importOriginal) => ({
  ...(await importOriginal<typeof import('vue-i18n')>()),
  useI18n: () => ({ t: (key: string) => key, locale }),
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

function mountView(attachTo?: HTMLElement, renderDialogs = false) {
  return mount(PluginsView, {
    attachTo,
    global: {
      stubs: {
        AppLayout: { template: '<div><slot /></div>' },
        BaseDialog: renderDialogs ? false : { template: '<div><slot /></div>' },
        Teleport: renderDialogs,
        Icon: true,
        TotpStepUpDialog: renderDialogs ? {
          props: ['controller'],
          template: '<div v-if="controller.visible.value"><input aria-label="TOTP" /></div>',
        } : true,
      },
    },
  })
}

describe('管理员插件页二次验证', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    stepUpRun.mockImplementation((action: () => Promise<unknown>) => action())
    listPlugins.mockResolvedValue([plugin])
    getPluginStatus.mockResolvedValue({ healthy: false, message: '' })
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

describe('plugin-reported status', () => {
  const enabledPlugin = { ...plugin, state: 'enabled' as const }

  beforeEach(() => {
    vi.clearAllMocks()
    stepUpRun.mockImplementation((action: () => Promise<unknown>) => action())
    listPlugins.mockResolvedValue([enabledPlugin])
    enablePlugin.mockResolvedValue(enabledPlugin)
    getPluginStatus.mockResolvedValue({ healthy: false, message: '' })
    createUISession.mockResolvedValue({
      url: '/api/v1/plugin-ui/token/index.html#bridge_token=bridge',
      bridge_token: 'bridge',
      ui_bridge_version: 1,
      expires_at: '2026-08-22T01:00:00Z',
    })
  })

  it.each([
    { healthy: true, key: 'admin.plugins.pluginReady', message: 'Privacy masking is ready' },
    { healthy: false, key: 'admin.plugins.pluginUnavailable', message: 'Inference unavailable' },
  ])('shows the plugin-reported status on an enabled plugin card (healthy: $healthy)', async ({ healthy, key, message }) => {
    let resolveStatus!: (status: { healthy: boolean; message: string }) => void
    getPluginStatus.mockReturnValueOnce(new Promise(resolve => { resolveStatus = resolve }))
    const wrapper = mountView()
    await flushPromises()

    expect(getPluginStatus).toHaveBeenCalledWith(7)
    expect(wrapper.text()).not.toContain(key)
    resolveStatus({ healthy, message })
    await flushPromises()
    expect(wrapper.text()).toContain(key)
    expect(wrapper.text()).toContain(message)
  })

  it('does not request status for disabled or errored plugins', async () => {
    listPlugins.mockResolvedValue([plugin, { ...plugin, id: 8, state: 'error' }])
    const wrapper = mountView()
    await flushPromises()

    expect(getPluginStatus).not.toHaveBeenCalled()
    expect(wrapper.text()).not.toContain('admin.plugins.pluginReady')
    expect(wrapper.text()).not.toContain('admin.plugins.pluginUnavailable')
  })

  it('keeps the card rendered when the status request fails', async () => {
    getPluginStatus.mockRejectedValueOnce(new Error('status unavailable'))
    const wrapper = mountView()
    await flushPromises()

    expect(getPluginStatus).toHaveBeenCalledWith(7)
    expect(wrapper.text()).toContain('Test Transport')
    expect(wrapper.text()).not.toContain('admin.plugins.pluginReady')
    expect(wrapper.text()).not.toContain('admin.plugins.pluginUnavailable')
    expect(showError).not.toHaveBeenCalled()
  })

  it('refreshes the status after the configuration dialog closes', async () => {
    getPluginStatus
      .mockResolvedValueOnce({ healthy: false, message: 'Inference unavailable' })
      .mockResolvedValueOnce({ healthy: true, message: 'Privacy masking is ready' })
    const wrapper = mountView()
    await flushPromises()
    expect(wrapper.text()).toContain('admin.plugins.pluginUnavailable')

    await wrapper.findAll('button').find(item => item.text() === 'admin.plugins.configure')!.trigger('click')
    await flushPromises()
    wrapper.getComponent(BaseDialog).vm.$emit('close')
    await flushPromises()

    expect(getPluginStatus).toHaveBeenCalledTimes(2)
    expect(wrapper.text()).toContain('admin.plugins.pluginReady')
    expect(wrapper.text()).toContain('Privacy masking is ready')
  })

  it('ignores a stale status response after the list reloads', async () => {
    let resolveOld!: (status: { healthy: boolean; message: string }) => void
    getPluginStatus
      .mockReturnValueOnce(new Promise(resolve => { resolveOld = resolve }))
      .mockResolvedValueOnce({ healthy: true, message: 'Fresh status' })
    const wrapper = mountView()
    await flushPromises()
    await wrapper.findAll('button').find(item => item.text() === 'admin.plugins.enable')!.trigger('click')
    await flushPromises()

    resolveOld({ healthy: false, message: 'Stale status' })
    await flushPromises()
    expect(wrapper.text()).toContain('admin.plugins.pluginReady')
    expect(wrapper.text()).toContain('Fresh status')
    expect(wrapper.text()).not.toContain('Stale status')
  })
})

describe('content plugin groups', () => {
  const protectedGroup = { id: 17, name: 'Engineering', platform: 'openai', status: 'active', enabled: true }
  const excludedGroup = { id: 26, name: 'Archive', platform: 'anthropic', status: 'inactive', enabled: false }

  beforeEach(() => {
    vi.clearAllMocks()
    stepUpRun.mockImplementation((action: () => Promise<unknown>) => action())
    listPlugins.mockResolvedValue([plugin, contentPlugin, { ...contentPlugin, id: 10, name: 'Other content plugin' }])
    getPluginStatus.mockResolvedValue({ healthy: false, message: '' })
    listPluginGroups.mockImplementation(async () => [{ ...protectedGroup }, { ...excludedGroup }])
    setPluginGroupEnabled.mockImplementation(async (_id: number, groupId: number, enabled: boolean) => ({
      group_id: groupId, enabled,
    }))
  })

  async function openGroups() {
    const wrapper = mountView(document.body, true)
    await flushPromises()
    const buttons = wrapper.findAll('article button').filter(button => button.text() === 'admin.plugins.groups')
    await buttons[0].trigger('click')
    await flushPromises()
    const getButton = (label: string) => wrapper.findAll('button').find(button => button.text() === label)!
    const getSwitches = () => wrapper.findAll('[role="switch"]')
    const close = () => getButton('common.close').trigger('click')
    return { wrapper, buttons, getButton, getSwitches, close }
  }

  async function useRealGroupStepUp() {
    const actual = await vi.importActual<typeof import('@/composables/useStepUp')>('@/composables/useStepUp')
    const controller = actual.useStepUp()
    vi.mocked(useStepUp).mockReturnValueOnce(controller)
    return controller
  }

  it('opens on a disabled content plugin and searches groups by name, ID and platform', async () => {
    const { wrapper, buttons, getButton, getSwitches } = await openGroups()
    expect(buttons.map(button => button.element.closest('article')?.querySelector('h3')?.textContent?.trim()))
      .toEqual(['Privacy Mask', 'Other content plugin'])
    expect(listPluginGroups).toHaveBeenCalledWith(9)
    expect(wrapper.text()).toContain('admin.plugins.groupScope.masterOff')
    expect(wrapper.text()).toContain('admin.plugins.groupScope.description')

    const search = wrapper.get('input[type="search"]')
    const closeButton = getButton('common.close')
    expect(document.activeElement).toBe(search.element)
    await search.trigger('keydown', { key: 'Tab', shiftKey: true })
    expect(document.activeElement).toBe(closeButton.element)
    await closeButton.trigger('keydown', { key: 'Tab' })
    expect(document.activeElement).toBe(search.element)
    expect(wrapper.get('label[for="plugin-group-search"]').text()).toBe('admin.plugins.groupScope.search')
    expect(getSwitches().map(item => item.attributes('aria-checked'))).toEqual(['true', 'false'])
    expect(wrapper.text()).toContain('admin.plugins.groupScope.inactive')

    await search.setValue('  ENGINEERING  ')
    expect(wrapper.get('[role="dialog"] li').text()).toContain('#17')
    expect(getSwitches()).toHaveLength(1)
    for (const term of ['#26', 'anthropic']) {
      await search.setValue(term)
      const row = wrapper.get('[role="dialog"] li')
      expect(row.text()).toContain('Archive')
      expect(row.text()).toContain('admin.groups.platforms.anthropic')
      expect(getSwitches()).toHaveLength(1)
    }
    await search.setValue('missing')
    expect(wrapper.get('[role="status"]').text()).toBe('admin.plugins.groupScope.noMatches')
    expect(getSwitches()).toHaveLength(0)
  })

  it('keeps toggles absent on load failure and distinguishes an empty result after retry', async () => {
    listPluginGroups.mockRejectedValueOnce(new Error('load failed')).mockResolvedValueOnce([])
    const { wrapper, getButton, getSwitches } = await openGroups()
    expect(wrapper.get('[role="alert"]').text()).toBe('admin.plugins.groupScope.loadFailed')
    expect(getSwitches()).toHaveLength(0)

    await getButton('admin.plugins.groupScope.retry').trigger('click')
    await flushPromises()
    expect(listPluginGroups.mock.calls).toEqual([[9], [9]])
    expect(wrapper.find('[role="alert"]').exists()).toBe(false)
    expect(wrapper.get('[role="status"]').text()).toBe('admin.plugins.groupScope.empty')
    expect(getSwitches()).toHaveLength(0)
  })

  it('confirms turning off, waits for the PUT, and only changes the selected group', async () => {
    let resolveWrite!: (result: { group_id: number; enabled: boolean }) => void
    setPluginGroupEnabled.mockReturnValueOnce(new Promise(resolve => { resolveWrite = resolve }))
    const { wrapper, getButton, getSwitches } = await openGroups()
    await getSwitches()[0].trigger('click')
    expect(wrapper.getComponent(ConfirmDialog).props('message')).toBe('admin.plugins.groupScope.confirmMessage')
    expect(setPluginGroupEnabled).not.toHaveBeenCalled()
    expect(stepUpRun).not.toHaveBeenCalled()
    expect(getSwitches()[0].attributes('aria-checked')).toBe('true')

    await getButton('common.cancel').trigger('click')
    expect(setPluginGroupEnabled).not.toHaveBeenCalled()
    await getSwitches()[0].trigger('click')
    await getButton('admin.plugins.groupScope.confirmOff').trigger('click')
    expect(stepUpRun).toHaveBeenCalledTimes(1)
    expect(setPluginGroupEnabled.mock.calls).toEqual([[9, 17, false]])
    expect(getSwitches()[0].attributes('aria-checked')).toBe('true')
    expect(getSwitches()[0].attributes('aria-disabled')).toBe('true')
    await getSwitches()[1].trigger('click')
    expect(setPluginGroupEnabled).toHaveBeenCalledTimes(1)

    resolveWrite({ group_id: 17, enabled: false })
    await flushPromises()
    expect(getSwitches().map(item => item.attributes('aria-checked'))).toEqual(['false', 'false'])
    expect(listPluginGroups).toHaveBeenCalledTimes(1)
  })

  it('retains the saved state on a rejected write when turning on without confirmation', async () => {
    setPluginGroupEnabled.mockRejectedValueOnce({ status: 403, message: 'write failed' })
    const { wrapper, getSwitches } = await openGroups()
    await getSwitches()[1].trigger('click')
    await flushPromises()
    expect(wrapper.getComponent(ConfirmDialog).props('show')).toBe(false)
    expect(setPluginGroupEnabled.mock.calls).toEqual([[9, 26, true]])
    expect(showError).toHaveBeenCalledWith('write failed')
    expect(listPluginGroups.mock.calls).toEqual([[9]])
    expect(getSwitches().map(item => item.attributes('aria-checked'))).toEqual(['true', 'false'])

    await getSwitches()[1].trigger('click')
    await flushPromises()
    expect(stepUpRun).toHaveBeenCalledTimes(2)
    expect(getSwitches().map(item => item.attributes('aria-checked'))).toEqual(['true', 'true'])
  })

  it.each([
    ['network failure', { status: 0, message: 'Connection lost' }],
    ['timeout', { status: 408, message: 'Request timed out' }],
    ['conflict', { status: 409, message: 'Group changed' }],
    ['server error', { status: 500, message: 'Server error' }],
    ['lost response', new Error('Connection reset')],
  ])('hides the switches after %s and displays the readback state', async (_reason, error) => {
    let resolveReadback!: (groups: Array<typeof protectedGroup>) => void
    listPluginGroups.mockResolvedValueOnce([{ ...protectedGroup }])
      .mockReturnValueOnce(new Promise(resolve => { resolveReadback = resolve }))
    setPluginGroupEnabled.mockRejectedValueOnce(error)
    const { wrapper, getButton, getSwitches } = await openGroups()
    expect(getSwitches()[0].attributes('aria-checked')).toBe('true')
    await getSwitches()[0].trigger('click')
    await getButton('admin.plugins.groupScope.confirmOff').trigger('click')
    await flushPromises()

    expect(wrapper.get('[role="status"]').text()).toBe('common.loading')
    expect(getSwitches()).toHaveLength(0)
    expect(listPluginGroups.mock.calls).toEqual([[9], [9]])
    expect(setPluginGroupEnabled.mock.calls).toEqual([[9, 17, false]])

    resolveReadback([{ ...protectedGroup, enabled: false }])
    await flushPromises()
    expect(getSwitches()[0].attributes('aria-checked')).toBe('false')
    expect(setPluginGroupEnabled.mock.calls).toEqual([[9, 17, false]])
  })

  it('shows a readback failure without preserving the old switches or retrying the write', async () => {
    listPluginGroups.mockResolvedValueOnce([{ ...protectedGroup }])
      .mockRejectedValueOnce(new Error('Readback failed'))
      .mockResolvedValueOnce([{ ...protectedGroup, enabled: false }])
    setPluginGroupEnabled.mockRejectedValueOnce({ status: 500, message: 'Server error' })
    const { wrapper, getButton, getSwitches } = await openGroups()
    await getSwitches()[0].trigger('click')
    await getButton('admin.plugins.groupScope.confirmOff').trigger('click')
    await flushPromises()

    expect(wrapper.get('[role="alert"]').text()).toBe('admin.plugins.groupScope.loadFailed')
    expect(getSwitches()).toHaveLength(0)
    await getButton('admin.plugins.groupScope.retry').trigger('click')
    await flushPromises()

    expect(listPluginGroups.mock.calls).toEqual([[9], [9], [9]])
    expect(setPluginGroupEnabled.mock.calls).toEqual([[9, 17, false]])
    expect(getSwitches()[0].attributes('aria-checked')).toBe('false')
  })

  it('reconciles a response that identifies a different group', async () => {
    setPluginGroupEnabled.mockResolvedValueOnce({ group_id: 26, enabled: false })
    const { getButton, getSwitches } = await openGroups()
    await getSwitches()[0].trigger('click')
    await getButton('admin.plugins.groupScope.confirmOff').trigger('click')
    await flushPromises()

    expect(listPluginGroups.mock.calls).toEqual([[9], [9]])
    expect(getSwitches()[0].attributes('aria-checked')).toBe('true')
  })

  it.each(['result', 'error'])('ignores a late list %s for a different plugin', async (outcome) => {
    let settleOld!: () => void
    listPluginGroups.mockReturnValueOnce(new Promise((resolve, reject) => {
      settleOld = () => outcome === 'result' ? resolve([protectedGroup]) : reject(new Error('stale failure'))
    })).mockResolvedValueOnce([{ ...excludedGroup, name: 'Other plugin group' }])
    const { wrapper, buttons, close } = await openGroups()
    expect(wrapper.get('[role="status"]').text()).toBe('common.loading')
    await close()
    await buttons[1].trigger('click')
    await flushPromises()
    settleOld()
    await flushPromises()

    expect(listPluginGroups.mock.calls).toEqual([[9], [10]])
    expect(wrapper.get('[role="dialog"] li').text()).toContain('Other plugin group')
    expect(wrapper.find('[role="alert"]').exists()).toBe(false)
  })

  it('reads again after an already dispatched PUT when reopening the same plugin', async () => {
    let resolveWrite!: (result: { group_id: number; enabled: boolean }) => void
    setPluginGroupEnabled.mockReturnValueOnce(new Promise(resolve => { resolveWrite = resolve }))
    listPluginGroups.mockResolvedValueOnce([{ ...excludedGroup }])
      .mockResolvedValueOnce([{ ...excludedGroup, enabled: true }])
    const { wrapper, buttons, getSwitches, close } = await openGroups()
    await getSwitches()[0].trigger('click')
    await close()
    await buttons[0].trigger('click')
    expect(wrapper.get('[role="status"]').text()).toBe('common.loading')
    expect(listPluginGroups).toHaveBeenCalledTimes(1)
    expect(getSwitches()).toHaveLength(0)

    resolveWrite({ group_id: 26, enabled: true })
    await flushPromises()
    expect(listPluginGroups.mock.calls).toEqual([[9], [9]])
    expect(getSwitches()[0].attributes('aria-checked')).toBe('true')
  })

  it('leaves another plugin’s group and pending action intact after a late PUT', async () => {
    let resolveOld!: (result: { group_id: number; enabled: boolean }) => void
    let resolveCurrent!: (result: { group_id: number; enabled: boolean }) => void
    setPluginGroupEnabled
      .mockReturnValueOnce(new Promise(resolve => { resolveOld = resolve }))
      .mockReturnValueOnce(new Promise(resolve => { resolveCurrent = resolve }))
    const { buttons, getButton, getSwitches, close } = await openGroups()
    await getSwitches()[1].trigger('click')
    await close()
    await buttons[1].trigger('click')
    await flushPromises()
    await getSwitches()[0].trigger('click')
    await getButton('admin.plugins.groupScope.confirmOff').trigger('click')
    expect(setPluginGroupEnabled.mock.calls).toEqual([[9, 26, true], [10, 17, false]])

    resolveOld({ group_id: 26, enabled: true })
    await flushPromises()
    expect(getSwitches().map(item => item.attributes('aria-checked'))).toEqual(['true', 'false'])
    expect(getSwitches()[0].attributes('aria-disabled')).toBe('true')

    resolveCurrent({ group_id: 17, enabled: false })
    await flushPromises()
    expect(getSwitches().map(item => item.attributes('aria-checked'))).toEqual(['false', 'false'])
  })

  it('cancels only the off confirmation when Escape is pressed', async () => {
    const { wrapper, getButton, getSwitches } = await openGroups()
    await getSwitches()[0].trigger('click')
    await getButton('admin.plugins.groupScope.confirmOff').trigger('keydown', { key: 'Escape' })

    expect(wrapper.getComponent(ConfirmDialog).props('show')).toBe(false)
    expect(getSwitches()[0].attributes('aria-checked')).toBe('true')
    expect(setPluginGroupEnabled).not.toHaveBeenCalled()
  })

  it('cancels only TOTP with Escape and ignores verification from the cancelled attempt', async () => {
    const { wrapper, getButton, getSwitches } = await openGroups()
    const cancelled = await useRealGroupStepUp()
    setPluginGroupEnabled.mockRejectedValueOnce({ code: 'STEP_UP_REQUIRED' })
    await getSwitches()[0].trigger('click')
    await getButton('admin.plugins.groupScope.confirmOff').trigger('click')
    await flushPromises()

    await wrapper.get('input[aria-label="TOTP"]').trigger('keydown', { key: 'Escape' })
    await flushPromises()
    expect(wrapper.find('input[aria-label="TOTP"]').exists()).toBe(false)
    expect(getSwitches()[0].attributes('aria-checked')).toBe('true')
    expect(document.activeElement).toBe(wrapper.get('input[type="search"]').element)
    expect(listPluginGroups.mock.calls).toEqual([[9]])
    expect(setPluginGroupEnabled.mock.calls).toEqual([[9, 17, false]])
    expect(showError).not.toHaveBeenCalled()

    const current = await useRealGroupStepUp()
    setPluginGroupEnabled.mockRejectedValueOnce({ code: 'STEP_UP_REQUIRED' })
    await getSwitches()[1].trigger('click')
    await flushPromises()
    expect(wrapper.find('input[aria-label="TOTP"]').exists()).toBe(true)
    cancelled.onVerified()
    await flushPromises()
    expect(wrapper.find('input[aria-label="TOTP"]').exists()).toBe(true)
    expect(setPluginGroupEnabled.mock.calls).toEqual([[9, 17, false], [9, 26, true]])

    current.onVerified()
    await flushPromises()
    expect(setPluginGroupEnabled.mock.calls).toEqual([[9, 17, false], [9, 26, true], [9, 26, true]])
    expect(getSwitches().map(item => item.attributes('aria-checked'))).toEqual(['true', 'true'])
  })

  it('retries the confirmed change after TOTP and updates only after success', async () => {
    const { getButton, getSwitches } = await openGroups()
    const controller = await useRealGroupStepUp()
    setPluginGroupEnabled.mockRejectedValueOnce({ code: 'STEP_UP_REQUIRED' })
    await getSwitches()[0].trigger('click')
    await getButton('admin.plugins.groupScope.confirmOff').trigger('click')
    await flushPromises()
    expect(controller.visible.value).toBe(true)
    expect(getSwitches()[0].attributes('aria-checked')).toBe('true')
    expect(setPluginGroupEnabled.mock.calls).toEqual([[9, 17, false]])

    controller.onVerified()
    await flushPromises()
    expect(setPluginGroupEnabled.mock.calls).toEqual([[9, 17, false], [9, 17, false]])
    expect(getSwitches()[0].attributes('aria-checked')).toBe('false')
  })

  it.each([0, 1])('does not retry after verification when reopened on card %s', async (card) => {
    const { buttons, getButton, getSwitches, close } = await openGroups()
    const controller = await useRealGroupStepUp()
    setPluginGroupEnabled.mockRejectedValueOnce({ code: 'STEP_UP_REQUIRED' })
    await getSwitches()[0].trigger('click')
    await getButton('admin.plugins.groupScope.confirmOff').trigger('click')
    await flushPromises()
    expect(controller.visible.value).toBe(true)

    await close()
    await buttons[card].trigger('click')
    await flushPromises()
    controller.onVerified()
    await flushPromises()

    expect(setPluginGroupEnabled.mock.calls).toEqual([[9, 17, false]])
    expect(getSwitches()[0].attributes('aria-checked')).toBe('true')
    expect(showError).not.toHaveBeenCalled()
  })

  it('does not open a TOTP prompt for a challenge received after closing', async () => {
    const { getSwitches, close } = await openGroups()
    const controller = await useRealGroupStepUp()
    let rejectWrite!: (error: { code: string }) => void
    setPluginGroupEnabled.mockReturnValueOnce(new Promise((_, reject) => { rejectWrite = reject }))
    await getSwitches()[1].trigger('click')
    await close()
    rejectWrite({ code: 'STEP_UP_REQUIRED' })
    await flushPromises()

    expect(controller.visible.value).toBe(false)
    expect(setPluginGroupEnabled.mock.calls).toEqual([[9, 26, true]])
    expect(showError).not.toHaveBeenCalled()
  })
})

const previewResult = { text: '<masked>', blocked: false, hits: [{ kind: 'email', action: 'mask', count: 1 }] }
const externalDraft = { inference: { mode: 'external' } }
const requestPorts: MessageChannel[] = []

function bridgeMessagePort() {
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
    locale.value = 'en'
    stepUpRun.mockImplementation((action: () => Promise<unknown>) => action())
    getPluginConfig.mockResolvedValue({})
    savePluginConfig.mockResolvedValue({ enabled: true })
    testPluginConfig.mockResolvedValue({ success: true, message: 'ok', latency_ms: 1 })
    previewPlugin.mockResolvedValue(previewResult)
    listPlugins.mockResolvedValue([contentPlugin, { ...contentPlugin, id: 10, name: 'Other content plugin' }])
    getPluginStatus.mockResolvedValue({ healthy: false, message: '' })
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

  it('advertises the initial Chinese locale and preview alongside the config payload', async () => {
    locale.value = 'zh'
    const { frame } = await openContentPlugin()
    const post = vi.spyOn(frame, 'postMessage')
    sendBridgeMessage(frame, { type: 'config.load' })
    await flushPromises()

    expect(post).toHaveBeenCalledWith({
      source: 'sub2api-plugin-host', bridge_token: 'bridge', request_id: 'request',
      type: 'config.load.result', ok: true, config: {}, content_preview: true, locale: 'zh',
    }, '*')
  })

  it.each([true, false])('uses the latest locale on a document-owned channel (config loaded: %s)', async (loaded) => {
    const config = { enabled: true }
    let settleConfig!: () => void
    getPluginConfig.mockReturnValueOnce(new Promise((resolve, reject) => {
      settleConfig = () => loaded ? resolve(config) : reject(new Error('config unavailable'))
    }))
    const { wrapper, iframe, frame } = await openContentPlugin()
    const url = iframe.attributes('src')
    const postWindow = vi.spyOn(frame, 'postMessage')
    const { port, post } = bridgeMessagePort()
    sendBridgeMessage(frame, { type: 'config.load' }, { ports: [port] })
    expect(getPluginConfig).toHaveBeenCalledWith(9)

    locale.value = 'zh'
    await flushPromises()
    expect(post).not.toHaveBeenCalled()
    settleConfig()
    await flushPromises()
    expect(post).toHaveBeenNthCalledWith(1, {
      source: 'sub2api-plugin-host', bridge_token: 'bridge', request_id: 'request',
      type: 'config.load.result', locale: 'zh',
      ...(loaded ? { ok: true, config, content_preview: true } : { ok: false, error: 'config unavailable' }),
    })

    locale.value = 'en'
    await flushPromises()
    expect(post).toHaveBeenNthCalledWith(2, {
      source: 'sub2api-plugin-host', bridge_token: 'bridge', type: 'ui.locale', locale: 'en',
    })
    expect(postWindow).not.toHaveBeenCalled()
    expect(wrapper.get('iframe').element).toBe(iframe.element)
    expect(iframe.attributes('src')).toBe(url)
    expect(createUISession).toHaveBeenCalledTimes(1)
    expect(getPluginConfig).toHaveBeenCalledTimes(1)
  })

  it.each(['navigate', 'close', 'replace'])('stops notifying the locale channel after %s', async (reason) => {
    const { wrapper, buttons, iframe, frame } = await openContentPlugin()
    const postWindow = vi.spyOn(frame, 'postMessage')
    const { port, post, close } = bridgeMessagePort()
    sendBridgeMessage(frame, { type: 'config.load' }, { ports: [port] })
    await flushPromises()
    expect(post).toHaveBeenCalledTimes(1)

    if (reason === 'navigate') {
      await iframe.trigger('load')
    } else {
      wrapper.getComponent(BaseDialog).vm.$emit('close')
      if (reason === 'replace') await buttons[1].trigger('click')
      await flushPromises()
      const stale = bridgeMessagePort()
      sendBridgeMessage(frame, { type: 'config.load' }, { ports: [stale.port] })
      expect(getPluginConfig).toHaveBeenCalledTimes(1)
    }

    locale.value = 'zh'
    await flushPromises()
    expect(close).toHaveBeenCalledTimes(1)
    expect(post).toHaveBeenCalledTimes(1)
    expect(postWindow).not.toHaveBeenCalled()
  })

  it.each([true, false])('ignores locale and config replies after the frame detaches (loaded: %s)', async (loaded) => {
    let resolveConfig!: (config: Record<string, unknown>) => void
    getPluginConfig.mockReturnValueOnce(new Promise<Record<string, unknown>>((resolve) => { resolveConfig = resolve }))
    const { iframe, frame } = await openContentPlugin()
    const postWindow = vi.spyOn(frame, 'postMessage')
    const { port, post } = bridgeMessagePort()
    sendBridgeMessage(frame, { type: 'config.load' }, { ports: [port] })
    if (loaded) {
      resolveConfig({ enabled: true })
      await flushPromises()
    }
    post.mockClear()

    iframe.element.remove()
    locale.value = 'zh'
    resolveConfig({ enabled: true })
    const rejected = bridgeMessagePort()
    sendBridgeMessage(frame, { type: 'config.load', request_id: 'detached' }, { ports: [rejected.port] })
    await flushPromises()

    expect(post).not.toHaveBeenCalled()
    expect(rejected.post).not.toHaveBeenCalled()
    expect(postWindow).not.toHaveBeenCalled()
    expect(getPluginConfig).toHaveBeenCalledTimes(1)
  })

  it('falls back to English and never broadcasts locale to a legacy frame', async () => {
    locale.value = 'unknown'
    const { frame } = await openContentPlugin()
    const post = vi.spyOn(frame, 'postMessage')
    sendBridgeMessage(frame, { type: 'config.load' })
    await flushPromises()
    expect(post).toHaveBeenCalledWith(expect.objectContaining({ locale: 'en' }), '*')
    post.mockClear()
    locale.value = 'zh'
    await flushPromises()
    expect(post).not.toHaveBeenCalled()
  })

  it.each(['navigate', 'close'])('discards a pending locale subscription after %s', async (reason) => {
    let resolveConfig!: (config: Record<string, unknown>) => void
    getPluginConfig.mockReturnValueOnce(new Promise<Record<string, unknown>>((resolve) => { resolveConfig = resolve }))
    const { wrapper, iframe, frame } = await openContentPlugin()
    const postWindow = vi.spyOn(frame, 'postMessage')
    const { port, post, close } = bridgeMessagePort()
    sendBridgeMessage(frame, { type: 'config.load' }, { ports: [port] })
    if (reason === 'navigate') await iframe.trigger('load')
    else wrapper.getComponent(BaseDialog).vm.$emit('close')

    resolveConfig({ enabled: true })
    locale.value = 'zh'
    await flushPromises()
    expect(post).not.toHaveBeenCalled()
    expect(postWindow).not.toHaveBeenCalled()
    expect(close).toHaveBeenCalledTimes(1)
  })

  it('waits for localized parent consent and delivers the result only to the requesting document', async () => {
    const { wrapper, frame } = await openContentPlugin()
    const { port, recipient, close } = bridgeMessagePort()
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
    const { port, post } = bridgeMessagePort()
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
    const { port, post } = bridgeMessagePort()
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
    const { port, post } = bridgeMessagePort()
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
    const { port, post } = bridgeMessagePort()
    requestPreview(frame, port, data)
    await flushPromises()

    expect(stepUpRun).not.toHaveBeenCalled()
    expect(post).toHaveBeenCalledWith(expect.objectContaining({
      ok: false, error: 'admin.plugins.previewInvalid',
    }))
  })

  it('ignores unknown authors and requests without a dedicated response port', async () => {
    const { wrapper, frame } = await openContentPlugin()
    const { port, post } = bridgeMessagePort()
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
    const original = bridgeMessagePort()
    const duplicate = bridgeMessagePort()
    const current = bridgeMessagePort()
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
    const { port, post, close } = bridgeMessagePort()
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
    const { port, post, close } = bridgeMessagePort()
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
