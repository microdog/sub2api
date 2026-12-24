import { enableAutoUnmount, flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { useAppStore } from '@/stores/app'
import {
  checkUpdates,
  getRollbackVersions,
  performUpdate,
  restartService,
  rollback,
  type VersionInfo
} from '@/api/admin/system'
import VersionBadge from '../VersionBadge.vue'

const { auth } = vi.hoisted(() => ({ auth: { isAdmin: true } }))

vi.mock('@/stores', () => ({
  useAppStore: () => useAppStore(),
  useAuthStore: () => auth
}))
vi.mock('@/api/admin/system', () => ({
  checkUpdates: vi.fn(),
  getRollbackVersions: vi.fn(),
  performUpdate: vi.fn(),
  restartService: vi.fn(),
  rollback: vi.fn()
}))
vi.mock('@/api/auth', () => ({ getPublicSettings: vi.fn() }))
vi.mock('@/i18n', () => ({ i18n: { global: { t: (key: string) => key } } }))
vi.mock('vue-i18n', () => ({ useI18n: () => ({ t: (key: string) => key }) }))
vi.mock('@/composables/useClipboard', () => ({
  useClipboard: () => ({ copied: false, copyToClipboard: vi.fn() })
}))

enableAutoUnmount(afterEach)

function versionInfo(overrides: Partial<VersionInfo> = {}): VersionInfo {
  return {
    current_version: '0.2.32',
    latest_version: '0.2.33',
    has_update: true,
    build_type: 'microdog-r1',
    cached: false,
    release_info: {
      name: 'Upstream release',
      body: 'Upstream release notes',
      published_at: '2026-12-23T00:00:00Z',
      html_url: 'https://github.com/Wei-Shaw/sub2api/releases/tag/v0.2.33'
    },
    ...overrides
  }
}

async function clickButton(wrapper: VueWrapper, label: string) {
  const button = wrapper.findAll('button').find((item) => item.text().includes(label))
  expect(button).toBeDefined()
  await button!.trigger('click')
  await flushPromises()
}

function expectNoMutationRequests() {
  expect(getRollbackVersions).not.toHaveBeenCalled()
  expect(performUpdate).not.toHaveBeenCalled()
  expect(rollback).not.toHaveBeenCalled()
  expect(restartService).not.toHaveBeenCalled()
}

describe('VersionBadge fork identification', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    setActivePinia(createPinia())
    auth.isAdmin = true
    vi.mocked(checkUpdates).mockResolvedValue(versionInfo())
  })

  it.each([
    ['microdog-r1', true, 'microdog r1'],
    ['microdog-r12', false, 'microdog r12'],
    ['microdog-dev', true, 'microdog dev']
  ])('renders %s as plain text regardless of update metadata', async (buildType, hasUpdate, label) => {
    vi.mocked(checkUpdates).mockResolvedValue(versionInfo({ build_type: buildType, has_update: hasUpdate }))
    const wrapper = mount(VersionBadge, { props: { version: '0.2.31' } })
    await flushPromises()

    expect(wrapper.text()).toBe(`v0.2.32 · ${label}`)
    expect(wrapper.get('span').isVisible()).toBe(true)
    expect(wrapper.find('button, a, [role="button"], [tabindex], [title], [aria-hidden="true"]').exists()).toBe(false)
    await wrapper.get('span').trigger('click')
    await wrapper.get('span').trigger('keydown', { key: 'Enter' })
    expect(vi.mocked(checkUpdates).mock.calls).toEqual([[false]])
    expectNoMutationRequests()
  })

  it('keeps a cold admin badge static until the reply identifies the fork', async () => {
    const { promise, resolve } = Promise.withResolvers<VersionInfo>()
    vi.mocked(checkUpdates).mockReturnValue(promise)
    const wrapper = mount(VersionBadge, { props: { version: '0.2.32' } })

    expect(wrapper.text()).toBe('v0.2.32')
    expect(wrapper.find('button, a, [title]').exists()).toBe(false)
    await wrapper.get('span').trigger('click')
    resolve(versionInfo())
    await flushPromises()

    expect(wrapper.text()).toBe('v0.2.32 · microdog r1')
    expect(vi.mocked(checkUpdates).mock.calls).toEqual([[false]])
    expectNoMutationRequests()
  })

  it('keeps a failed metadata request static without claiming up-to-date status', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    vi.mocked(checkUpdates).mockRejectedValue(new Error('offline'))
    const wrapper = mount(VersionBadge, { props: { version: '0.2.32' } })
    await flushPromises()

    expect(wrapper.text()).toBe('v0.2.32')
    expect(wrapper.find('button, a, [title]').exists()).toBe(false)
    expectNoMutationRequests()
    vi.mocked(console.error).mockRestore()
  })

  it('uses cached fork metadata without requesting an upstream refresh', async () => {
    const store = useAppStore()
    await store.fetchVersion()
    vi.mocked(checkUpdates).mockClear()
    const wrapper = mount(VersionBadge)
    await flushPromises()

    expect(wrapper.text()).toBe('v0.2.32 · microdog r1')
    expect(checkUpdates).not.toHaveBeenCalled()
    expect(wrapper.find('button, a, [title]').exists()).toBe(false)
    expectNoMutationRequests()
  })

  it.each([
    ['0.2.32', 'v0.2.32 · microdog r1'],
    [undefined, 'microdog r1']
  ])('handles absent reply version with public version %s', async (publicVersion, expected) => {
    vi.mocked(checkUpdates).mockResolvedValue(versionInfo({ current_version: '' }))
    const wrapper = mount(VersionBadge, { props: { version: publicVersion } })
    await flushPromises()

    expect(wrapper.text()).toBe(expected)
    expect(wrapper.find('button, a, [title]').exists()).toBe(false)
  })

  it('removes an open upstream dropdown when refreshed metadata identifies the fork', async () => {
    vi.mocked(checkUpdates).mockResolvedValueOnce(versionInfo({ build_type: 'release' }))
    const wrapper = mount(VersionBadge)
    await flushPromises()
    await wrapper.get('button').trigger('click')
    expect(wrapper.find('a').exists()).toBe(true)

    await wrapper.get('button[title="version.refresh"]').trigger('click')
    await flushPromises()

    expect(wrapper.text()).toBe('v0.2.32 · microdog r1')
    expect(wrapper.find('button, a, [title]').exists()).toBe(false)
    expect(checkUpdates).toHaveBeenNthCalledWith(2, true)
    expectNoMutationRequests()
  })

  it('preserves release update and restart controls after clearing the version cache', async () => {
    vi.mocked(checkUpdates).mockResolvedValue(versionInfo({ build_type: 'release' }))
    vi.mocked(performUpdate).mockResolvedValue({ message: 'Updated', need_restart: true })
    const wrapper = mount(VersionBadge)
    await flushPromises()
    expect(wrapper.get('button').attributes('title')).toBe('version.updateAvailable')
    await wrapper.get('button').trigger('click')
    expect(wrapper.get('a').attributes('href')).toContain('Wei-Shaw/sub2api/releases/')
    await clickButton(wrapper, 'version.updateNow')

    expect(performUpdate).toHaveBeenCalledOnce()
    expect(useAppStore().versionLoaded).toBe(false)
    expect(wrapper.text()).toContain('version.restartNow')
  })

  it('preserves release rollback version selection', async () => {
    vi.mocked(checkUpdates).mockResolvedValue(versionInfo({ build_type: 'release', has_update: false }))
    vi.mocked(getRollbackVersions).mockResolvedValue({
      versions: [{ version: '0.2.31', published_at: '2026-12-20T00:00:00Z', html_url: '#' }]
    })
    const wrapper = mount(VersionBadge)
    await flushPromises()
    expect(wrapper.get('button').attributes('title')).toBe('version.upToDate')
    await wrapper.get('button').trigger('click')
    await clickButton(wrapper, 'version.rollback')
    await clickButton(wrapper, 'v0.2.31')

    expect(getRollbackVersions).toHaveBeenCalledOnce()
    expect(wrapper.get('code').text()).toContain('Wei-Shaw/sub2api/v0.2.31/deploy/install.sh')
    expect(wrapper.text()).toContain('version.rollbackConfirm')
  })

  it.each(['source', 'microdog', 'other-microdog-r1'])('preserves ordinary %s build hints', async (buildType) => {
    vi.mocked(checkUpdates).mockResolvedValue(versionInfo({ build_type: buildType }))
    const wrapper = mount(VersionBadge)
    await flushPromises()
    await wrapper.get('button').trigger('click')

    expect(wrapper.text()).toContain('version.sourceModeHint')
    expect(wrapper.get('a').attributes('href')).toContain('Wei-Shaw/sub2api/releases/')
    expectNoMutationRequests()
  })

  it.each(['0.2.32', undefined])('keeps non-admin version %s public and static with cached fork metadata', async (publicVersion) => {
    const store = useAppStore()
    await store.fetchVersion()
    vi.mocked(checkUpdates).mockClear()
    auth.isAdmin = false
    const wrapper = mount(VersionBadge, { props: { version: publicVersion } })
    await flushPromises()

    expect(wrapper.text()).toBe(publicVersion ? `v${publicVersion}` : '')
    expect(wrapper.find('button, a, [title]').exists()).toBe(false)
    expect(checkUpdates).not.toHaveBeenCalled()
    expectNoMutationRequests()
  })
})
