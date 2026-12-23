'use strict'

const token = new URLSearchParams(location.hash.slice(1)).get('bridge_token') || ''
const pending = new Map()
let mappingKey = ''
let config = null
let loadedActions = {}
const defaults = {
  mapping_key: '',
  mapping_ttl_seconds: 86400,
  policy: { secrets: true, personal: false, words: [], words_any_case: false, rules: [], allow: [], actions: {} },
}
const byId = (id) => document.getElementById(id)

function request(type, values = {}) {
  const requestId = crypto.randomUUID()
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pending.delete(requestId)
      reject(new Error('The host did not respond in time.'))
    }, 20000)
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

function display(value) {
  config = structuredClone(value && typeof value === 'object' ? value : defaults)
  config = { ...structuredClone(defaults), ...config, policy: { ...structuredClone(defaults.policy), ...(config.policy || {}) } }
  mappingKey = typeof config.mapping_key === 'string' ? config.mapping_key : ''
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
  let rules
  try { rules = JSON.parse(byId('rules').value || '[]') } catch { throw new Error('Custom rules must be valid JSON.') }
  if (!Array.isArray(rules)) throw new Error('Custom rules must be a JSON array.')
  rules = rules.map((rule) => typeof rule?.kind === 'string' ? { ...rule, kind: rule.kind.toLowerCase() } : rule)
  const words = byId('words').value.split('\n').map((v) => v.trim()).filter(Boolean)
  const allow = byId('allow').value.split('\n').map((v) => v.trim()).filter(Boolean)
  const days = Number(byId('retention').value)
  if (!Number.isInteger(days) || days < 1 || days > 90) throw new Error('Retention must be an integer from 1 to 90 days.')
  const actions = normalizeActions(loadedActions)
  if (byId('action').value !== 'preserve') {
    const kinds = new Set(['api_key', 'private_key', 'jwt', 'password', 'named_secret', 'email', 'phone', 'ssn', 'cn_id', 'bank_card', 'word'])
    for (const rule of rules) if (typeof rule?.kind === 'string') kinds.add(rule.kind.toLowerCase())
    for (const kind of Object.keys(actions)) kinds.add(kind.toLowerCase())
    for (const kind of kinds) actions[kind.toLowerCase()] = byId('action').value
  }
  return {
    mapping_key: mappingKey,
    mapping_ttl_seconds: days * 86400,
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
    const names = [['active', 'active'], ['completed', 'completed'], ['blocked', 'blocked'], ['failed', 'failed'], ['hits', 'detections'], ['unresolved', 'unresolved placeholders']]
    byId('counts').textContent = names.map(([key, label]) => `${label}: ${Number(snapshot[key] || 0)}`).join(' · ')
  } catch { byId('counts').textContent = '' }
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
  } catch (error) {
    byId('message').textContent = error.message
  }
  await refreshStatus()
}

byId('save').addEventListener('click', async () => {
  const button = byId('save')
  button.disabled = true
  byId('message').textContent = 'Saving…'
  try {
    const response = await request('config.save', { config: currentConfig() })
    if (!response.ok) throw new Error(response.error || 'Configuration was not saved.')
    display(response.config)
    byId('message').textContent = 'Saved. Testing encrypted mapping storage…'
    const test = await request('config.test')
    if (!test.ok || !test.result?.success) throw new Error(test.result?.message || test.error || 'Configuration test failed.')
    byId('message').textContent = test.result.message || 'Configuration and encrypted storage test passed.'
    showStatus({ healthy: true, message: 'Configuration saved and mapping storage tested.', status_json: test.result.status_json })
  } catch (error) {
    byId('message').textContent = error.message
  } finally { button.disabled = false }
})

window.addEventListener('beforeunload', () => {
  for (const item of pending.values()) { clearTimeout(item.timer); item.reject(new Error('Configuration UI closed.')) }
  pending.clear()
})

parent.postMessage({ source: 'sub2api-plugin-ui', bridge_token: token, type: 'sub2api.plugin.ready' }, '*')
void load()
const statusTimer = setInterval(() => { void refreshStatus() }, 15000)
window.addEventListener('beforeunload', () => clearInterval(statusTimer), { once: true })
