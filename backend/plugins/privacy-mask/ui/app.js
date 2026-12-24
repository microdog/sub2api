'use strict'

const token = new URLSearchParams(location.hash.slice(1)).get('bridge_token') || ''
const pending = new Map()
let mappingKey = ''
let config = null
let loadedActions = {}
const defaults = {
  mapping_key: '',
  cache_mode: 'memory',
  mapping_ttl_seconds: 86400,
  policy: { secrets: true, personal: false, words: [], words_any_case: false, rules: [], allow: [], actions: {} },
}
const byId = (id) => document.getElementById(id)
const nativeBuild = globalThis.privacyMaskNative === true
const knownBuild = typeof globalThis.privacyMaskNative === 'boolean'
const missingBuildMessage = 'Build information is missing or invalid. Reinstall a complete signed native or external-only package, then reopen this page. Saving is disabled until the package can be identified.'
let saveBlockedMessage = ''
byId('build-info').textContent = nativeBuild
  ? 'Native build · Linux amd64 · System glibc required · Rules, internal CPU, and external inference'
  : knownBuild
    ? 'External-only build · Linux including Alpine · Rules and external inference, no glibc required'
    : 'Package build could not be identified'
if (nativeBuild) {
  const internalOption = new Option('Internal · plugin CPU', 'internal')
  byId('mode').insertBefore(internalOption, byId('mode').lastElementChild)
}
updateBuildCompatibility()

function updateBuildCompatibility(options) {
  saveBlockedMessage = !knownBuild ? missingBuildMessage : !nativeBuild && options?.mode === 'internal'
    ? 'This package cannot load the saved Internal policy. Reinstall Native on a Linux amd64 gateway with glibc, save External or Rules only, then switch back to this package. Keep the existing mapping key.'
    : ''
  byId('build-warning-message').textContent = saveBlockedMessage
  byId('build-warning').hidden = !saveBlockedMessage
  byId('mode').disabled = Boolean(saveBlockedMessage)
}

const tagField = byId('placeholder-tag')
const noteField = byId('placeholder-note')
let useDefaultNote = true

function defaultPlaceholderNote() {
  return noteField.defaultValue.replace(tagField.defaultValue, () => tagField.value || tagField.defaultValue)
}

function request(type, values = {}) {
  const requestId = crypto.randomUUID()
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pending.delete(requestId)
      reject(new Error('The host did not respond in time.'))
    }, type === 'config.test' ? 35000 : 20000)
    pending.set(requestId, { resolve, reject, timer, type })
    parent.postMessage({ source: 'sub2api-plugin-ui', bridge_token: token, type, request_id: requestId, ...values }, '*')
  })
}

window.addEventListener('message', (event) => {
  if (event.source !== parent) return
  const message = event.data
  if (!message || message.source !== 'sub2api-plugin-host' || message.bridge_token !== token) return
  const item = pending.get(message.request_id)
  if (!item || message.type !== `${item.type}.result`) return
  pending.delete(message.request_id)
  clearTimeout(item.timer)
  item.resolve(message)
})

function lines(value) {
  return Array.isArray(value) ? value.join('\n') : ''
}

function normalizeActions(actions) {
  const normalized = {}
  const keys = Object.keys(actions || {}).sort((left, right) => {
    const canonicalOrder = Number(left === left.toLowerCase()) - Number(right === right.toLowerCase())
    if (canonicalOrder !== 0) return canonicalOrder
    return left < right ? -1 : left > right ? 1 : 0
  })
  for (const kind of keys) normalized[kind.toLowerCase()] = actions[kind]
  return normalized
}

const detectors = [
  { name: 'astrlink-guard', field: 'guard-score', initial: 0.8 },
  { name: 'privacy-filter', field: 'filter-score', initial: 0.5 },
]

function updatePlaceholderOptions() {
  noteField.disabled = !byId('inject-placeholder-note').checked
}

tagField.addEventListener('input', () => {
  if (useDefaultNote) noteField.value = defaultPlaceholderNote()
})
noteField.addEventListener('input', () => { useDefaultNote = noteField.value === defaultPlaceholderNote() })

function updateModelOptions() {
  const mode = byId('mode').value
  byId('model-options').hidden = !mode || mode === 'rules'
  byId('internal-options').hidden = !nativeBuild || mode !== 'internal'
  byId('external-warning').hidden = mode !== 'external'
  for (const { name, field } of detectors) byId(field).disabled = !byId(name).checked
}

function displayModels(options) {
  updateBuildCompatibility(options)
  byId('mode').value = options?.mode ?? 'rules'
  byId('timeout').value = String(options?.timeout_ms ?? 30000)
  byId('batching').checked = options?.batching === true
  byId('threads').value = String(options?.cpu_threads ?? 0)
  for (const { name, field, initial } of detectors) {
    byId(name).checked = options ? Object.hasOwn(options.models, name) : name === 'astrlink-guard'
    byId(field).value = String(options?.models?.[name] ?? initial)
  }
  updateModelOptions()
}

function modelOptions() {
  const mode = byId('mode').value
  if (mode === 'rules') return undefined
  if (mode !== 'external' && !(nativeBuild && mode === 'internal')) throw new Error('Select an available inference mode.')
  if (!byId('secrets').checked && !byId('personal').checked) throw new Error('Enable secret or personal data detection to use a model.')
  const models = {}
  for (const { name, field } of detectors) {
    if (!byId(name).checked) continue
    const score = byId(field).valueAsNumber
    if (!(score > 0 && score <= 1)) throw new Error('Minimum scores must be greater than zero and at most one.')
    models[name] = score
  }
  if (!Object.keys(models).length) throw new Error('Select at least one model.')
  const timeout = byId('timeout').valueAsNumber
  if (!Number.isInteger(timeout) || timeout < 100 || timeout > 120000) throw new Error('Inference timeout must be 100–120000 milliseconds.')
  const threads = mode === 'internal' ? byId('threads').valueAsNumber : 0
  if (!Number.isInteger(threads) || threads < 0 || threads > 256) throw new Error('CPU threads must be an integer from 0 to 256.')
  return { mode, models, timeout_ms: timeout, batching: byId('batching').checked, ...(threads ? { cpu_threads: threads } : {}) }
}

byId('mode').addEventListener('change', updateModelOptions)
byId('inject-placeholder-note').addEventListener('change', updatePlaceholderOptions)
for (const { name } of detectors) byId(name).addEventListener('change', updateModelOptions)

function display(value) {
  config = structuredClone(value && typeof value === 'object' ? value : defaults)
  config = { ...structuredClone(defaults), ...config, policy: { ...structuredClone(defaults.policy), ...(config.policy || {}) } }
  mappingKey = typeof config.mapping_key === 'string' ? config.mapping_key : ''
  tagField.value = config.placeholder_tag || tagField.defaultValue
  byId('inject-placeholder-note').checked = config.inject_placeholder_note !== false
  useDefaultNote = config.placeholder_note == null
  noteField.value = useDefaultNote ? defaultPlaceholderNote() : config.placeholder_note
  updatePlaceholderOptions()
  displayModels(config.inference)
  byId('cache-mode').value = config.cache_mode || 'memory'
  const policy = config.policy
  byId('secrets').checked = policy.secrets === true
  byId('personal').checked = policy.personal === true
  byId('words').value = lines(policy.words)
  byId('words-any-case').checked = policy.words_any_case === true
  byId('rules').value = JSON.stringify(Array.isArray(policy.rules) ? policy.rules : [], null, 2)
  byId('allow').value = lines(policy.allow)
  loadedActions = normalizeActions(policy.actions)
  byId('action').value = 'preserve'
  byId('retention').value = String(Math.min(90, Math.max(1, Math.ceil(Number(config.mapping_ttl_seconds || 86400) / 86400))))
}

function currentConfig() {
  if (saveBlockedMessage) throw new Error(saveBlockedMessage)
  let rules
  try { rules = JSON.parse(byId('rules').value || '[]') } catch { throw new Error('Custom rules must be valid JSON.') }
  if (!Array.isArray(rules)) throw new Error('Custom rules must be a JSON array.')
  rules = rules.map((rule) => typeof rule?.kind === 'string' ? { ...rule, kind: rule.kind.toLowerCase() } : rule)
  const words = byId('words').value.split('\n').map((v) => v.trim()).filter(Boolean)
  const allow = byId('allow').value.split('\n').map((v) => v.trim()).filter(Boolean)
  const days = Number(byId('retention').value)
  if (!Number.isInteger(days) || days < 1 || days > 90) throw new Error('Retention must be an integer from 1 to 90 days.')
  const placeholderTag = tagField.value
  if (!/^[A-Za-z0-9_-]{1,32}$/.test(placeholderTag)) throw new Error('Placeholder tag must contain 1–32 ASCII letters, digits, hyphens, or underscores.')
  const injectPlaceholderNote = byId('inject-placeholder-note').checked
  const placeholderNote = noteField.value
  if (new TextEncoder().encode(placeholderNote).length > 4096) throw new Error('Placeholder note must be at most 4096 bytes.')
  if (injectPlaceholderNote && !placeholderNote.trim()) throw new Error('Placeholder note cannot be empty when injection is enabled.')
  const actions = normalizeActions(loadedActions)
  if (byId('action').value !== 'preserve') {
    const kinds = new Set(['api_key', 'private_key', 'jwt', 'password', 'named_secret', 'email', 'phone', 'ssn', 'cn_id', 'bank_card', 'word', 'person', 'address', 'date', 'account', 'ip_address', 'url'])
    for (const rule of rules) if (typeof rule?.kind === 'string') kinds.add(rule.kind.toLowerCase())
    for (const kind of Object.keys(actions)) kinds.add(kind.toLowerCase())
    for (const kind of kinds) actions[kind.toLowerCase()] = byId('action').value
  }
  return {
    mapping_key: mappingKey,
    cache_mode: byId('cache-mode').value,
    inference: modelOptions(),
    mapping_ttl_seconds: days * 86400,
    placeholder_tag: placeholderTag,
    inject_placeholder_note: injectPlaceholderNote,
    placeholder_note: useDefaultNote ? undefined : placeholderNote,
    policy: {
      secrets: byId('secrets').checked,
      personal: byId('personal').checked,
      words,
      words_any_case: byId('words-any-case').checked,
      rules,
      allow,
      actions,
    },
  }
}

function showStatus(result) {
  const status = result && typeof result === 'object' ? result : {}
  byId('status').textContent = status.healthy ? (status.message || 'Ready') : (status.message || 'Unavailable')
  try {
    const snapshot = JSON.parse(status.status_json || '{}')
    byId('model-status').textContent = snapshot.models?.length ? `${snapshot.inference_mode} · ${snapshot.models.join(' + ')} · ${snapshot.inference_state}` : ''
    const names = [['active', 'active'], ['completed', 'completed'], ['blocked', 'blocked'], ['failed', 'failed'], ['hits', 'detections'], ['unresolved', 'unresolved placeholders']]
    byId('counts').textContent = names.map(([key, label]) => `${label}: ${Number(snapshot[key] || 0)}`).join(' · ')
    const counters = [['cache_hits', 'memory hits'], ['cache_shared', 'shared hits'], ['cache_misses', 'misses'], ['cache_joined', 'joined scans']]
    byId('cache-counts').textContent = snapshot.models?.length ? counters.map(([key, label]) => `${label}: ${Number(snapshot[key] || 0)}`).join(' · ') : ''
  } catch {
    byId('counts').textContent = ''
    byId('cache-counts').textContent = ''
  }
}

async function refreshStatus() {
  try {
    const response = await request('plugin.status')
    if (response.ok) showStatus(response.result)
    else byId('status').textContent = response.error || 'Status unavailable.'
  } catch (error) { byId('status').textContent = error.message }
}

async function load() {
  try {
    const response = await request('config.load')
    if (!response.ok) throw new Error(response.error || 'Unable to load configuration.')
    display(response.config)
    byId('save').disabled = Boolean(saveBlockedMessage)
  } catch (error) {
    byId('message').textContent = error.message
  }
  await refreshStatus()
}

byId('save').addEventListener('click', async () => {
  const button = byId('save')
  button.disabled = true
  let saved = false
  byId('message').textContent = 'Saving…'
  try {
    const response = await request('config.save', { config: currentConfig() })
    if (!response.ok) throw new Error(response.error || 'Configuration was not saved.')
    saved = true
    display(response.config)
    byId('message').textContent = 'Saved. Testing detection and encrypted storage…'
    const test = await request('config.test')
    if (!test.ok || !test.result?.success) throw new Error(test.result?.message || test.error || 'Configuration test failed.')
    byId('message').textContent = test.result.message || 'Configuration and encrypted storage test passed.'
    showStatus({ healthy: true, message: 'Configuration saved and tested.', status_json: test.result.status_json })
  } catch (error) {
    byId('message').textContent = saved ? `Saved, but the test failed: ${error.message}` : error.message
  } finally { button.disabled = Boolean(saveBlockedMessage) }
})

window.addEventListener('beforeunload', () => {
  for (const item of pending.values()) { clearTimeout(item.timer); item.reject(new Error('Configuration UI closed.')) }
  pending.clear()
})

parent.postMessage({ source: 'sub2api-plugin-ui', bridge_token: token, type: 'sub2api.plugin.ready' }, '*')
void load()
const statusTimer = setInterval(() => { void refreshStatus() }, 15000)
window.addEventListener('beforeunload', () => clearInterval(statusTimer), { once: true })
