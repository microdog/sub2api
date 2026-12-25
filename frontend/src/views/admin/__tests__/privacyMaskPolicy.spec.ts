import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { TextEncoder } from 'node:util'
import { flushPromises } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'

const uiDirectory = resolve(process.cwd(), '../backend/plugins/privacy-mask/ui')
const html = readFileSync(resolve(uiDirectory, 'index.html'), 'utf8')
const translations = readFileSync(resolve(uiDirectory, 'i18n.js'), 'utf8')
const application = readFileSync(resolve(uiDirectory, 'app.js'), 'utf8')

type Entry = {
  kind?: string
  prefix?: string
  pattern?: string
  value?: string
  any_case?: boolean
}

type Policy = {
  secrets?: boolean
  personal?: boolean
  custom?: boolean
  rules?: Entry[]
  exceptions?: Entry[]
  actions?: Record<string, string>
  kinds?: Record<string, boolean>
}

type Configuration = { policy: Policy }
type BridgeRequest = {
  type: string
  request_id: string
  bridge_token: string
  config?: Configuration
}

const listeners: Array<{
  type: string
  listener: EventListenerOrEventListenerObject
  options?: boolean | AddEventListenerOptions
}> = []

function control<T extends HTMLElement>(selector: string): T {
  const node = document.querySelector<T>(selector)
  if (!node) throw new Error(`Missing editor control ${selector}`)
  return node
}

function input(selector: string, value: string) {
  const node = control<HTMLInputElement | HTMLSelectElement>(selector)
  node.value = value
  node.dispatchEvent(new Event('input', { bubbles: true }))
}

function categoryControl(kind: string, field: 'action' | 'detection') {
  return `[aria-label="${kind} ${field}"]`
}

async function loadEditor(policy: Policy, locale = 'en') {
  document.body.innerHTML = new DOMParser().parseFromString(html, 'text/html').body.innerHTML
  window.history.replaceState({}, '', '#bridge_token=policy-editor-test')
  vi.stubGlobal('TextEncoder', TextEncoder)
  vi.stubGlobal('privacyMaskNative', false)
  vi.stubGlobal('privacyMaskCategories', [
    { kind: 'email', label: 'Email addresses', group: 'personal', enabled: true, rule: true },
    { kind: 'birthday', label: 'Labeled birthdays', group: 'personal', enabled: false, rule: true },
    { kind: 'word', label: 'Protected words', group: 'custom', enabled: true, rule: true },
  ])
  // The host responds through the supported window-message fallback for config.load.
  vi.stubGlobal('MessageChannel', class {
    port1 = { close() {} }
    port2 = { close() {} }
  })
  const originalAddEventListener = window.addEventListener.bind(window)
  vi.spyOn(window, 'addEventListener').mockImplementation((type, listener, options) => {
    listeners.push({ type, listener, options })
    originalAddEventListener(type, listener, options)
  })
  const saves: Configuration[] = []
  const requests: string[] = []
  vi.spyOn(window, 'postMessage').mockImplementation((request: BridgeRequest) => {
    if (request.type === 'sub2api.plugin.ready') return
    requests.push(request.type)
    let result: object = {}
    if (request.type === 'config.load') result = { config: { policy }, locale }
    if (request.type === 'config.save') {
      saves.push(request.config!)
      result = { config: request.config }
    }
    if (request.type === 'config.test') result = { result: { success: true } }
    window.dispatchEvent(new MessageEvent('message', {
      source: window,
      data: {
        source: 'sub2api-plugin-host',
        bridge_token: request.bridge_token,
        request_id: request.request_id,
        type: `${request.type}.result`,
        ok: true,
        ...result,
      },
    }))
  })
  window.eval(translations)
  window.eval(application)
  await flushPromises()
  expect(control<HTMLButtonElement>('#save').disabled).toBe(false)
  expect(control<HTMLFieldSetElement>('#settings-fields').disabled).toBe(false)
  return { saves, requests }
}

async function save() {
  control<HTMLButtonElement>('#save').click()
  await flushPromises()
}

afterEach(() => {
  window.dispatchEvent(new Event('beforeunload'))
  for (const { type, listener, options } of listeners.splice(0)) {
    window.removeEventListener(type, listener, options)
  }
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  delete (window as unknown as Record<string, unknown>).privacyMaskI18n
  window.history.replaceState({}, '', window.location.pathname)
  document.body.replaceChildren()
})

describe('Privacy Mask policy editor kind references', () => {
  it('drops settings for removed configured rules while retaining disabled builtin settings', async () => {
    const { saves, requests } = await loadEditor({
      rules: [{ kind: 'internal_token', prefix: 'internal_' }],
      actions: { internal_token: 'warn', email: 'block' },
      kinds: { internal_token: false, email: false },
    })

    control<HTMLButtonElement>('#rules .entry button').click()
    await save()

    expect(saves).toHaveLength(1)
    expect(saves[0]!.policy.rules).toEqual([])
    expect(saves[0]!.policy.actions).toEqual({ email: 'block' })
    expect(saves[0]!.policy.kinds).toEqual({ email: false })
    expect(requests).toContain('config.test')
    expect(control('#message').textContent).toBe('Configuration and encrypted storage test passed.')
  })

  it('serializes renamed custom kinds and their disabled settings without the previous kind', async () => {
    const { saves } = await loadEditor({
      rules: [{ kind: 'internal_token', prefix: 'internal_' }],
      actions: { internal_token: 'block', email: 'warn' },
      kinds: { internal_token: false, email: false },
    })

    input('#rules .entry input', ' RENAMED_TOKEN ')
    input(categoryControl('renamed_token', 'action'), 'warn')
    input(categoryControl('renamed_token', 'detection'), 'off')
    await save()

    expect(saves).toHaveLength(1)
    expect(saves[0]!.policy.rules).toEqual([{ kind: 'renamed_token', prefix: 'internal_' }])
    expect(saves[0]!.policy.actions).toEqual({ email: 'warn', renamed_token: 'warn' })
    expect(saves[0]!.policy.kinds).toEqual({ email: false, renamed_token: false })
  })

  it('preserves unsaved action and switch edits across temporary rule-name changes', async () => {
    const { saves } = await loadEditor({ rules: [{ kind: 'internal_token', prefix: 'internal_' }] })

    input(categoryControl('internal_token', 'action'), 'block')
    input(categoryControl('internal_token', 'detection'), 'off')
    for (const name of ['', '9invalid', 'temporary_kind', 'internal_token']) {
      input('#rules .entry input', name)
    }
    expect(control<HTMLSelectElement>(categoryControl('internal_token', 'action')).value).toBe('block')
    expect(control<HTMLSelectElement>(categoryControl('internal_token', 'detection')).value).toBe('off')
    await save()

    expect(saves).toHaveLength(1)
    expect(saves[0]!.policy.actions).toEqual({ internal_token: 'block' })
    expect(saves[0]!.policy.kinds).toEqual({ internal_token: false })
  })

  it('accepts disabled builtin and configured custom scopes and preserves global exceptions', async () => {
    const { saves } = await loadEditor({
      personal: false,
      custom: false,
      rules: [{ kind: 'internal_token', prefix: 'internal_' }],
      actions: { INTERNAL_TOKEN: 'warn', email: 'block', birthday: 'warn' },
      kinds: { internal_token: false, email: false, birthday: false },
      exceptions: [
        { kind: ' EMAIL ', value: 'person@example.test' },
        { kind: ' INTERNAL_TOKEN ', pattern: 'internal_[a-z]+' },
        { kind: 'birthday', value: '2000-01-02' },
        { value: 'global value', any_case: true },
        { kind: '   ', value: 'another global value' },
      ],
    })

    await save()

    expect(saves).toHaveLength(1)
    expect(saves[0]!.policy.actions).toEqual({ internal_token: 'warn', email: 'block', birthday: 'warn' })
    expect(saves[0]!.policy.kinds).toEqual({ internal_token: false, email: false, birthday: false })
    expect(saves[0]!.policy.exceptions).toEqual([
      { kind: 'email', value: 'person@example.test' },
      { kind: 'internal_token', pattern: 'internal_[a-z]+' },
      { kind: 'birthday', value: '2000-01-02' },
      { value: 'global value', any_case: true },
      { value: 'another global value' },
    ])
  })

  it.each(['remove', 'rename'])('requires correcting a scoped exception after rule %s', async (operation) => {
    const { saves } = await loadEditor({
      rules: [{ kind: 'internal_token', prefix: 'internal_' }],
      actions: { internal_token: 'warn' },
      kinds: { internal_token: false },
      exceptions: [{ value: 'global value' }, { kind: 'internal_token', value: 'internal_example' }],
    })

    if (operation === 'remove') control<HTMLButtonElement>('#rules .entry button').click()
    else input('#rules .entry input', 'renamed_token')
    await save()

    expect(saves).toEqual([])
    expect(control('#message').textContent).toBe('Exception 2 kind must match a built-in kind or a configured custom rule.')
    expect(control<HTMLInputElement>('#exceptions .entry:nth-child(2) input').value).toBe('internal_token')
    input('#exceptions .entry:nth-child(2) input', operation === 'remove' ? '' : 'renamed_token')
    await save()

    expect(saves).toHaveLength(1)
    expect(saves[0]!.policy.exceptions).toEqual([
      { value: 'global value' },
      { ...(operation === 'rename' ? { kind: 'renamed_token' } : {}), value: 'internal_example' },
    ])
    expect(saves[0]!.policy.actions).toEqual({})
    expect(saves[0]!.policy.kinds).toEqual({})
  })

  it.each([
    { field: 'actions', locale: 'en', label: 'emial action', message: 'Action kind "emial" must match a built-in kind or a configured custom rule.' },
    { field: 'actions', locale: 'zh', label: 'emial操作', message: '操作类别“emial”必须与内置类别或已配置的自定义规则匹配。' },
    { field: 'kinds', locale: 'en', label: 'emial detection', message: 'Detection kind "emial" must match a built-in kind or a configured custom rule.' },
    { field: 'kinds', locale: 'zh', label: 'emial检测', message: '检测类别“emial”必须与内置类别或已配置的自定义规则匹配。' },
  ])('rejects an unknown $field key in $locale after removing a configured custom rule', async ({ field, locale, label, message }) => {
    const policy: Policy = field === 'actions'
      ? { actions: { internal_token: 'warn', emial: 'block' } }
      : { kinds: { internal_token: false, emial: false } }
    policy.rules = [{ kind: 'internal_token', prefix: 'internal_' }]
    const { saves, requests } = await loadEditor(policy, locale)

    control<HTMLButtonElement>('#rules .entry button').click()
    await save()

    expect(saves).toEqual([])
    expect(requests).not.toContain('config.save')
    expect(control('#message').textContent).toBe(message)
    expect(control<HTMLSelectElement>(`[aria-label="${label}"]`).value).toBe(field === 'actions' ? 'block' : 'off')
  })

  it.each([
    ['en', 'Exception 2 kind must match a built-in kind or a configured custom rule.'],
    ['zh', '例外规则 2的类别必须与内置类别或已配置的自定义规则匹配。'],
  ])('reports an unknown exception scope in %s without saving or altering it', async (locale, message) => {
    const { saves, requests } = await loadEditor({
      exceptions: [{ value: 'global value' }, { kind: 'unknown_kind', value: 'scoped value' }],
    }, locale)

    await save()

    expect(saves).toEqual([])
    expect(requests).not.toContain('config.save')
    expect(control('#message').textContent).toBe(message)
    expect(control<HTMLInputElement>('#exceptions .entry:nth-child(2) input').value).toBe('unknown_kind')
    expect(control<HTMLTextAreaElement>('#exceptions .entry:nth-child(2) textarea').value).toBe('scoped value')
  })
})
