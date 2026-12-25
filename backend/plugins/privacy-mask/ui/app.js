'use strict'

const token = new URLSearchParams(location.hash.slice(1)).get('bridge_token') || ''
const pending = new Map()
const byId = (id) => document.getElementById(id)
const i18n = globalThis.privacyMaskI18n
const { t, text: setText, attribute: setAttribute } = i18n
i18n.scan(document)
const encoder = new TextEncoder()
const byteLength = (value) => encoder.encode(value).length
const kindPattern = /^[a-z][a-z0-9_]{0,31}$/
const maxEntries = 64
const previewLimit = 16 * 1024
const configLimit = 256 * 1024
const categories = Array.isArray(globalThis.privacyMaskCategories) ? globalThis.privacyMaskCategories : []
const catalog = new Map(categories.map((category) => [category.kind, category]))
const categoryRows = new Map()
const observedCustomKinds = new Set()
const listValues = new Map()
const entryRows = { rules: [], exceptions: [] }
const actions = Object.create(null)
const kinds = Object.create(null)
const actionLabels = { mask: 'Mask', warn: 'Warn', block: 'Block' }
const detectors = [
  { name: 'astrlink-guard', label: 'AstrLink Guard', field: 'guard-score', initial: 0.8 },
  { name: 'privacy-filter', label: 'OpenAI Privacy Filter', field: 'filter-score', initial: 0.5 },
]
const settingsFields = byId('settings-fields')
const tagField = byId('placeholder-tag')
const noteField = byId('placeholder-note')
const sampleField = byId('preview-sample')
const nativeBuild = globalThis.privacyMaskNative === true
const knownBuild = typeof globalThis.privacyMaskNative === 'boolean'
const missingBuildMessage = 'Build information is missing or invalid. Reinstall a complete signed native or external-only package, then reopen this page. Saving is disabled until the package can be identified.'
const noModelKindsMessage = 'Enable a kind supported by a selected model in the detection policy, or choose Rules only.'
let config = null
let saveBlockedMessage = ''
let useDefaultNote = true
let saving = false
let previewSupported = false
let previewRunning = false
let draftRevision = 0
let shownKinds = []
let localePort = null

setText(byId('build-info'), nativeBuild
  ? 'Native build · Linux amd64 · System glibc required · Rules, internal CPU, and external inference'
  : knownBuild
    ? 'External-only build · Linux including Alpine · Rules and external inference, no glibc required'
    : 'Package build could not be identified')
if (nativeBuild) {
  const internalOption = new Option('', 'internal')
  setText(internalOption, 'Internal · plugin CPU')
  byId('mode').insertBefore(internalOption, byId('mode').lastElementChild)
}
updateBuildCompatibility()

function updateBuildCompatibility(options) {
  saveBlockedMessage = !knownBuild || !categories.length ? missingBuildMessage : !nativeBuild && options?.mode === 'internal'
    ? 'This package cannot load the saved Internal policy. Reinstall Native on a Linux amd64 gateway with glibc, save External or Rules only, then switch back to this package. Keep the existing mapping key.'
    : ''
  setText(byId('build-warning-message'), saveBlockedMessage)
  byId('build-warning').hidden = !saveBlockedMessage
  byId('mode').disabled = Boolean(saveBlockedMessage)
}

function uiError(message, values = {}) {
  const error = new Error(message)
  error.uiMessage = { message, values }
  return error
}

function showError(node, error, saved = false) {
  const message = error.uiMessage?.message ?? error.message
  const values = error.uiMessage?.values ?? {}
  if (saved) setText(node, 'Saved, but the test failed. {error}', { error: () => t(message, values) })
  else setText(node, message, values)
}

function kindLabel(kind, metadata = catalog.get(kind)) {
  return metadata ? t(metadata.label) : kind
}

function responseMatches(message, id, type) {
  return Boolean(token.trim()) && message?.source === 'sub2api-plugin-host' && message.bridge_token === token &&
    message.request_id === id && message.type === type + '.result'
}

function request(type, values = {}) {
  if (!token.trim()) return Promise.reject(uiError('A valid host session is required. Reopen this page from Sub2API.'))
  const requestId = crypto.randomUUID()
  const keepsLocalePort = type === 'config.load'
  const channel = keepsLocalePort || type === 'content.preview' ? new MessageChannel() : null
  if (keepsLocalePort) {
    localePort?.close()
    localePort = channel.port1
  }
  return new Promise((resolve, reject) => {
    const close = () => {
      pending.delete(requestId)
      clearTimeout(timer)
      if (!keepsLocalePort) channel?.port1.close()
    }
    const item = {
      type,
      resolve(message) { close(); resolve(message) },
      reject(error) {
        if (keepsLocalePort) {
          channel.port1.close()
          if (localePort === channel.port1) localePort = null
        }
        close()
        reject(error)
      },
    }
    const timer = setTimeout(() => item.reject(uiError('The host did not respond in time.')),
      type === 'content.preview' ? 115000 : type === 'config.test' ? 35000 : 20000)
    pending.set(requestId, item)
    const message = { source: 'sub2api-plugin-ui', bridge_token: token, type, request_id: requestId, ...values }
    try {
      if (channel) {
        let loadAnswered = false
        channel.port1.onmessage = (event) => {
          if (keepsLocalePort && localePort !== channel.port1) return
          const response = event.data
          if (pending.has(requestId) && responseMatches(response, requestId, type)) {
            if (keepsLocalePort) {
              loadAnswered = true
              i18n.setLocale(response.locale)
            }
            item.resolve(response)
          } else if (keepsLocalePort && loadAnswered && response?.source === 'sub2api-plugin-host' &&
              token.trim() && response.bridge_token === token && response.type === 'ui.locale' &&
              (response.locale === 'en' || response.locale === 'zh')) {
            i18n.setLocale(response.locale)
          }
        }
        parent.postMessage(message, '*', [channel.port2])
      } else {
        parent.postMessage(message, '*')
      }
    } catch (error) {
      channel?.port2.close()
      item.reject(error)
    }
  })
}

window.addEventListener('message', (event) => {
  if (event.source !== parent) return
  const message = event.data
  const item = pending.get(message?.request_id)
  if (!item || item.type === 'content.preview' || !responseMatches(message, message.request_id, item.type)) return
  if (item.type === 'config.load') {
    i18n.setLocale(message.locale)
    localePort?.close()
    localePort = null
  }
  item.resolve(message)
})

function element(tag, text, className) {
  const node = document.createElement(tag)
  if (text) setText(node, text)
  if (className) node.className = className
  return node
}

function labelControl(text, control) {
  const label = element('label', text)
  label.append(control)
  return label
}

function setOptions(select, options) {
  select.replaceChildren(...options.map(([value, label]) => {
    const option = new Option('', value)
    setText(option, label)
    return option
  }))
}

function setList(id, values) {
  const entries = Array.isArray(values) ? values : []
  const field = byId(id)
  field.value = entries.join('\n')
  listValues.set(id, { entries, text: field.value })
}

function readList(id, label, limit) {
  const text = byId(id).value
  const saved = listValues.get(id)
  const lines = text.split('\n')
  const entries = text === saved.text ? saved.entries : (id === 'words' ? lines.map((value) => value.trim()) : lines).filter(Boolean)
  if (entries.length > 256 || entries.some((value) => !value || byteLength(value) > limit)) {
    throw uiError('{label} may contain up to 256 entries of 1–{limit} bytes each.', { label: () => t(label), limit })
  }
  return entries
}

function normalizeActions(values) {
  const normalized = Object.create(null)
  const keys = Object.keys(values || {}).sort((left, right) => {
    const canonicalOrder = Number(left === left.toLowerCase()) - Number(right === right.toLowerCase())
    if (canonicalOrder !== 0) return canonicalOrder
    return left < right ? -1 : left > right ? 1 : 0
  })
  for (const kind of keys) normalized[kind.toLowerCase()] = values[kind]
  return normalized
}

function replaceRecord(record, values) {
  for (const key of Object.keys(record)) delete record[key]
  Object.assign(record, values)
}

function groupState() {
  const personal = byId('personal').checked
  const infrastructure = byId('infrastructure').value
  return {
    secrets: byId('secrets').checked,
    personal,
    infrastructure: infrastructure === 'inherit' ? personal : infrastructure === 'on',
    custom: byId('custom').checked,
  }
}

function kindEnabled(category, groups) {
  return groups[category.group] && (kinds[category.kind] ?? category.enabled)
}

function selectedModels() {
  const mode = byId('mode').value
  return mode === 'internal' || mode === 'external' ? detectors.filter(({ name }) => byId(name).checked).map(({ name }) => name) : []
}

function hasModelKinds(groups, models) {
  return categories.some((category) => kindEnabled(category, groups) && category.models?.some((name) => models.includes(name)))
}

function defaultPlaceholderNote() {
  return noteField.defaultValue.replace('__D.', () => `__${tagField.value || tagField.defaultValue}.`)
}

function updatePlaceholderOptions() {
  noteField.disabled = !byId('inject-placeholder-note').checked
}

function updateModelOptions(groups = groupState(), models = selectedModels()) {
  const mode = byId('mode').value
  byId('model-options').hidden = !mode || mode === 'rules'
  byId('internal-options').hidden = !nativeBuild || mode !== 'internal'
  byId('external-warning').hidden = mode !== 'external'
  const coverage = byId('model-coverage')
  const message = !models.length ? 'Select at least one model.' : hasModelKinds(groups, models) ? '' : noModelKindsMessage
  coverage.hidden = !message
  setText(coverage, message)
  for (const { name, field } of detectors) byId(field).disabled = !byId(name).checked
}

function displayModels(options) {
  updateBuildCompatibility(options)
  byId('mode').value = options?.mode ?? 'rules'
  byId('timeout').value = String(options?.timeout_ms ?? 30000)
  byId('batching').checked = options?.batching === true
  byId('threads').value = String(options?.cpu_threads ?? 0)
  for (const { name, field, initial } of detectors) {
    byId(name).checked = options ? Object.hasOwn(options.models || {}, name) : name === 'astrlink-guard'
    byId(field).value = String(options?.models?.[name] ?? initial)
  }
}

function modelOptions(groups) {
  const mode = byId('mode').value
  if (mode === 'rules') return undefined
  if (mode !== 'external' && !(nativeBuild && mode === 'internal')) throw uiError('Select an available inference mode.')
  const selected = selectedModels()
  if (!selected.length) throw uiError('Select at least one model.')
  if (!hasModelKinds(groups, selected)) throw uiError(noModelKindsMessage)
  const models = {}
  for (const { name, field } of detectors) {
    if (!selected.includes(name)) continue
    const score = byId(field).valueAsNumber
    if (!(score > 0 && score <= 1)) throw uiError('Minimum scores must be greater than zero and at most one.')
    models[name] = score
  }
  const timeout = byId('timeout').valueAsNumber
  if (!Number.isInteger(timeout) || timeout < 100 || timeout > 120000) throw uiError('Inference timeout must be 100–120000 milliseconds.')
  const threads = mode === 'internal' ? byId('threads').valueAsNumber : 0
  if (!Number.isInteger(threads) || threads < 0 || threads > 256) throw uiError('CPU threads must be an integer from 0 to 256.')
  return { mode, models, timeout_ms: timeout, batching: byId('batching').checked, ...(threads ? { cpu_threads: threads } : {}) }
}

function createCategoryRow(kind, metadata) {
  const label = () => kindLabel(kind, metadata)
  const row = element('div', '', 'category')
  row.setAttribute('role', 'group')
  setAttribute(row, 'aria-label', '{label}', { label })
  const description = element('div', '', 'category-description')
  const sources = element('p', '', 'help')
  const heading = element('h3')
  setText(heading, '{label}', { label })
  description.append(heading, sources)
  const controls = element('div', '', 'category-controls')
  const toggle = element('select')
  setOptions(toggle, [['default', 'Default'], ['on', 'On'], ['off', 'Off']])
  toggle.addEventListener('input', () => {
    if (toggle.value === 'default') delete kinds[kind]
    else kinds[kind] = toggle.value === 'on'
    updatePolicy()
  })
  const action = element('select')
  setOptions(action, Object.entries(actionLabels))
  action.addEventListener('input', () => { actions[kind] = action.value })
  setAttribute(toggle, 'aria-label', '{label} detection', { label })
  setAttribute(action, 'aria-label', '{label} action', { label })
  controls.append(labelControl('Detection', toggle), labelControl('Action', action))
  let threshold
  if (metadata?.models?.length) {
    threshold = element('input')
    threshold.type = 'number'
    threshold.min = '0'
    threshold.max = '1'
    threshold.step = 'any'
    setAttribute(threshold, 'placeholder', 'Default')
    setAttribute(threshold, 'aria-label', '{label} minimum model score', { label })
    controls.append(labelControl('Min. score', threshold))
  }
  row.append(description, controls)
  byId(`categories-${metadata?.group ?? 'custom'}`).append(row)
  const controlsForKind = { row, sources, toggle, action, threshold, metadata }
  categoryRows.set(kind, controlsForKind)
  return controlsForKind
}

function updateCategoryRow(kind, controls, groups, models, hasCustomRule) {
  const { sources, toggle, action, threshold, metadata } = controls
  const listed = Boolean(metadata)
  const builtInOn = listed && kindEnabled(metadata, groups)
  const customOn = hasCustomRule && groups.custom && (kinds[kind] ?? true)
  const modelOn = builtInOn && metadata.models?.some((name) => models.includes(name))
  const ruleOn = builtInOn && metadata.rule && (kind !== 'word' || byId('words').value !== '')
  setText(sources, '{sources}', { sources: () => {
    const labels = []
    const source = (label, active) => active ? label : t('{label} (inactive)', { label })
    if (metadata?.rule) labels.push(source(t(kind === 'word' ? 'Protected words' : 'Built-in pattern'), ruleOn))
    for (const name of metadata?.models || []) {
      const label = detectors.find((detector) => detector.name === name)?.label ?? name
      labels.push(source(label, builtInOn && models.includes(name)))
    }
    if (hasCustomRule) labels.push(source(t('Custom rule'), customOn))
    return labels.join(' · ') || t('No matching rule configured.')
  } })
  const active = Boolean(ruleOn || modelOn || customOn)
  setText(toggle.options[0], hasCustomRule && metadata?.enabled === false ? 'Default (by source)' : metadata?.enabled === false ? 'Default (off)' : 'Default (on)')
  toggle.value = !Object.hasOwn(kinds, kind) ? 'default' : kinds[kind] ? 'on' : 'off'
  toggle.disabled = !((listed && groups[metadata.group]) || (hasCustomRule && groups.custom))
  action.value = actions[kind] ?? 'mask'
  action.disabled = !active
  if (threshold) threshold.disabled = !modelOn
}

function updatePolicy() {
  const groups = groupState()
  const models = selectedModels()
  const ruleKinds = new Set(entryRows.rules.map(({ kind }) => kind.value.trim().toLowerCase()).filter((kind) => kindPattern.test(kind)))
  for (const kind of ruleKinds) {
    if (!catalog.has(kind)) observedCustomKinds.add(kind)
  }
  const customKinds = new Set([...ruleKinds, ...Object.keys(actions), ...Object.keys(kinds)].filter((kind) => !catalog.has(kind)))
  for (const [kind, metadata] of catalog) {
    if (!categoryRows.has(kind)) createCategoryRow(kind, metadata)
  }
  for (const kind of customKinds) {
    if (!categoryRows.has(kind)) createCategoryRow(kind)
  }
  for (const [kind, controls] of categoryRows) {
    if (!catalog.has(kind) && !customKinds.has(kind)) {
      controls.row.remove()
      categoryRows.delete(kind)
      continue
    }
    updateCategoryRow(kind, controls, groups, models, ruleKinds.has(kind))
  }
  const availableKinds = [...catalog.keys(), ...customKinds]
  if (availableKinds.length !== shownKinds.length || availableKinds.some((kind, index) => kind !== shownKinds[index])) {
    byId('kind-options').replaceChildren(...availableKinds.map((kind) => {
      const option = new Option('', kind)
      setText(option, '{label}', { label: () => kindLabel(kind) })
      return option
    }))
    shownKinds = availableKinds
  }
  const infrastructureState = byId('infrastructure-state')
  infrastructureState.hidden = byId('infrastructure').value !== 'inherit'
  setText(infrastructureState, groups.personal ? 'Infrastructure follows personal data and is on.' : 'Infrastructure follows personal data and is off.')
  byId('rules-fields').disabled = !groups.custom
  byId('words-fields').disabled = !groups.custom || kinds.word === false
  updateModelOptions(groups, models)
}

function updateEntryLabels(id) {
  const type = id === 'rules' ? 'rule' : 'exception'
  const rows = entryRows[id]
  rows.forEach(({ legend, remove }, index) => {
    setText(legend, type === 'rule' ? 'Rule {number}' : 'Exception {number}', { number: index + 1 })
    setAttribute(remove, 'aria-label', type === 'rule' ? 'Remove rule {number}' : 'Remove exception {number}', { number: index + 1 })
  })
  byId(`add-${type}`).disabled = rows.length >= maxEntries
}

function appendEntry(id, entry = {}) {
  const isRule = id === 'rules'
  const literalKey = isRule ? 'prefix' : 'value'
  const literalLabel = isRule ? 'Literal prefix' : 'Literal value'
  const row = element('fieldset', '', 'entry')
  const legend = element('legend')
  const fields = element('div', '', 'entry-fields')
  const kind = element('input')
  kind.type = 'text'
  kind.maxLength = 32
  kind.spellcheck = false
  kind.autocomplete = 'off'
  kind.value = entry.kind ?? ''
  setAttribute(kind, 'placeholder', isRule ? 'e.g. internal_token' : 'All kinds')
  if (isRule) kind.addEventListener('input', updatePolicy)
  else kind.setAttribute('list', 'kind-options')
  const match = element('select')
  setOptions(match, [[literalKey, literalLabel], ['pattern', 'Go (RE2) expression']])
  const value = element('textarea')
  value.rows = 2
  value.spellcheck = false
  const valueLabel = element('label')
  const valueLabelText = element('span')
  valueLabel.append(valueLabelText, value)
  const drafts = { [literalKey]: entry[literalKey] ?? '', pattern: entry.pattern ?? '' }
  let current = entry.pattern ? 'pattern' : literalKey
  let originalValue
  const showValue = () => {
    setText(valueLabelText, current === 'pattern' ? 'Expression' : literalLabel)
    value.maxLength = current === 'pattern' || isRule ? 256 : 4096
    value.value = drafts[current]
    originalValue = value.value
  }
  const readValue = () => value.value === originalValue ? drafts[current] : value.value
  match.value = current
  showValue()
  match.addEventListener('input', () => {
    drafts[current] = readValue()
    current = match.value
    showValue()
  })
  fields.append(labelControl(isRule ? 'Kind' : 'Kind scope', kind), labelControl('Match type', match), valueLabel)
  const footer = element('div', '', 'entry-footer')
  const remove = element('button', 'Remove', 'secondary')
  remove.type = 'button'
  let anyCase
  if (!isRule) {
    anyCase = element('input')
    anyCase.type = 'checkbox'
    anyCase.checked = entry.any_case === true
    const label = element('label', '', 'check')
    const caption = document.createTextNode('')
    setText(caption, 'Ignore case')
    label.append(anyCase, caption)
    footer.append(label)
  }
  footer.append(remove)
  row.append(legend, fields, footer)
  const controls = { row, legend, kind, match, readValue, remove, anyCase }
  const rows = entryRows[id]
  remove.addEventListener('click', () => {
    const index = rows.indexOf(controls)
    rows.splice(index, 1)
    row.remove()
    updateEntryLabels(id)
    if (isRule) updatePolicy()
    const nextField = rows[index]?.kind ?? byId(isRule ? 'add-rule' : 'add-exception')
    nextField.focus()
    invalidatePreview()
  })
  rows.push(controls)
  byId(id).append(row)
  return kind
}

function displayEntries(id, entries) {
  entryRows[id].length = 0
  byId(id).replaceChildren()
  if (Array.isArray(entries)) for (const entry of entries) appendEntry(id, entry)
  updateEntryLabels(id)
}

function readEntries(id, allowedKinds) {
  const isRule = id === 'rules'
  return entryRows[id].map(({ kind, match, readValue, anyCase }, index) => {
    const name = kind.value.trim().toLowerCase()
    const entry = () => t(isRule ? 'Rule {number}' : 'Exception {number}', { number: index + 1 })
    if ((isRule || name) && !kindPattern.test(name)) {
      throw uiError('{entry} kind must start with a letter and contain up to 32 ASCII letters, digits, or underscores.', { entry })
    }
    if (!isRule && name && !allowedKinds.has(name)) {
      throw uiError('{entry} kind must match a built-in kind or a configured custom rule.', { entry })
    }
    const value = readValue()
    const limit = isRule || match.value === 'pattern' ? 256 : 4096
    if (!value || byteLength(value) > limit) throw uiError('{entry} needs a match value of 1–{limit} bytes.', { entry, limit })
    return { ...(name ? { kind: name } : {}), [match.value]: value, ...(anyCase?.checked ? { any_case: true } : {}) }
  })
}

function display(value) {
  observedCustomKinds.clear()
  config = value && typeof value === 'object' ? value : {}
  tagField.value = config.placeholder_tag || tagField.defaultValue
  byId('inject-placeholder-note').checked = config.inject_placeholder_note !== false
  useDefaultNote = config.placeholder_note == null
  noteField.value = useDefaultNote ? defaultPlaceholderNote() : config.placeholder_note
  updatePlaceholderOptions()
  displayModels(config.inference)
  byId('cache-mode').value = config.cache_mode || 'memory'
  const policy = config.policy || {}
  byId('secrets').checked = policy.secrets !== false
  byId('personal').checked = policy.personal === true
  byId('infrastructure').value = policy.infrastructure == null ? 'inherit' : policy.infrastructure ? 'on' : 'off'
  byId('custom').checked = policy.custom !== false
  setList('words', policy.words)
  byId('words-any-case').checked = policy.words_any_case === true
  byId('words-whole').checked = policy.words_whole === true
  setList('allow', policy.allow)
  byId('allow-any-case').checked = policy.allow_any_case === true
  byId('keep-key-form').checked = policy.keep_key_form === true
  byId('reject-attachments').checked = policy.attachments === 'reject'
  displayEntries('rules', policy.rules)
  displayEntries('exceptions', policy.exceptions)
  replaceRecord(actions, normalizeActions(policy.actions))
  replaceRecord(kinds, policy.kinds)
  byId('action').value = 'preserve'
  byId('apply-action').disabled = true
  byId('retention').value = String(retentionDays())
  updatePolicy()
  for (const [kind, { threshold }] of categoryRows) {
    if (threshold) threshold.value = policy.thresholds?.[kind] ?? ''
  }
}

function retentionDays() {
  return Math.min(90, Math.max(1, Math.ceil((config.mapping_ttl_seconds || 86400) / 86400)))
}

function currentConfig() {
  if (saveBlockedMessage) throw uiError(saveBlockedMessage)
  const days = Number(byId('retention').value)
  if (!Number.isInteger(days) || days < 1 || days > 90) throw uiError('Retention must be an integer from 1 to 90 days.')
  const placeholderTag = tagField.value
  if (!/^[A-Za-z0-9_-]{1,32}$/.test(placeholderTag)) throw uiError('Placeholder tag must contain 1–32 ASCII letters, digits, hyphens, or underscores.')
  const injectPlaceholderNote = byId('inject-placeholder-note').checked
  const placeholderNote = noteField.value
  if (byteLength(placeholderNote) > 4096) throw uiError('Placeholder note must be at most 4096 bytes.')
  if (injectPlaceholderNote && !placeholderNote.trim()) throw uiError('Placeholder note cannot be empty when injection is enabled.')
  const groups = groupState()
  const infrastructure = byId('infrastructure').value
  const rules = readEntries('rules')
  const allowedKinds = new Set([...catalog.keys(), ...rules.map(({ kind }) => kind)])
  const currentKinds = (values, message) => Object.fromEntries(Object.entries(values).filter(([kind]) => {
    if (allowedKinds.has(kind)) return true
    if (!observedCustomKinds.has(kind)) throw uiError(message, { kind })
    return false
  }))
  const thresholds = { ...config.policy?.thresholds }
  for (const [kind, { threshold, metadata }] of categoryRows) {
    if (!threshold) continue
    const score = threshold.valueAsNumber
    if (threshold.validity.badInput || (threshold.value !== '' && !(score > 0 && score <= 1))) {
      throw uiError('{label} minimum score must be greater than zero and at most one.', { label: () => kindLabel(kind, metadata) })
    }
    if (threshold.value === '') delete thresholds[kind]
    else thresholds[kind] = score
  }
  const options = {
    mapping_key: typeof config.mapping_key === 'string' ? config.mapping_key : '',
    cache_mode: byId('cache-mode').value,
    inference: modelOptions(groups),
    mapping_ttl_seconds: days === retentionDays() ? config.mapping_ttl_seconds || 86400 : days * 86400,
    placeholder_tag: placeholderTag,
    inject_placeholder_note: injectPlaceholderNote,
    placeholder_note: useDefaultNote ? undefined : placeholderNote,
    policy: {
      secrets: groups.secrets,
      personal: groups.personal,
      infrastructure: infrastructure === 'inherit' ? undefined : groups.infrastructure,
      custom: groups.custom && config.policy?.custom == null ? undefined : groups.custom,
      kinds: currentKinds(kinds, 'Detection kind "{kind}" must match a built-in kind or a configured custom rule.'),
      thresholds,
      words: readList('words', 'Protected words', 256),
      words_any_case: byId('words-any-case').checked,
      words_whole: byId('words-whole').checked,
      rules,
      allow: readList('allow', 'Exact values', 4096),
      allow_any_case: byId('allow-any-case').checked,
      exceptions: readEntries('exceptions', allowedKinds),
      keep_key_form: byId('keep-key-form').checked,
      attachments: byId('reject-attachments').checked ? 'reject' : undefined,
      actions: currentKinds(actions, 'Action kind "{kind}" must match a built-in kind or a configured custom rule.'),
    },
  }
  if (byteLength(JSON.stringify(options)) > configLimit) throw uiError('Configuration must be at most 256 KiB.')
  return options
}

function updatePreviewControls() {
  const available = previewSupported && !saveBlockedMessage
  byId('preview-controls').hidden = !available
  byId('preview-unavailable').hidden = available
  setText(byId('preview-unavailable'), saveBlockedMessage ? 'Preview requires a compatible package configuration.'
    : config ? 'Upgrade Sub2API to preview a draft policy here.' : 'Checking host support…')
  const size = byteLength(sampleField.value)
  setText(byId('preview-size'), '{size} / 16,384 bytes', { size: () => size.toLocaleString(i18n.locale === 'zh' ? 'zh-CN' : 'en-US') })
  sampleField.setAttribute('aria-invalid', String(size > previewLimit))
  byId('preview-run').disabled = !available || !size || size > previewLimit || saving || previewRunning
}

function clearPreviewResult() {
  const result = byId('preview-result')
  if (result.hidden) return
  result.hidden = true
  byId('preview-output').hidden = true
  byId('preview-warn').hidden = true
  byId('preview-text').textContent = ''
  byId('preview-hits').replaceChildren()
}

function invalidatePreview() {
  draftRevision++
  clearPreviewResult()
  setText(byId('preview-status'), previewRunning ? 'Draft or sample changed. Run a new preview after the current request finishes.' : '')
  updatePreviewControls()
}

function showPreview(result) {
  if (typeof result?.blocked !== 'boolean' || typeof result.text !== 'string' || !Array.isArray(result.hits) ||
      result.hits.length > 128 || byteLength(result.text) > configLimit) throw uiError('The host returned an invalid preview result.')
  const rows = []
  let warn = false
  for (const hit of result.hits) {
    const { kind, action, count } = hit ?? {}
    if (typeof kind !== 'string' || !kindPattern.test(kind) || !Object.hasOwn(actionLabels, action) ||
        !Number.isInteger(count) || count < 1 || count > 16384) throw uiError('The host returned an invalid preview result.')
    const row = document.createElement('tr')
    const label = element('td')
    setText(label, '{label}', { label: () => kindLabel(kind) })
    row.append(label, element('td', actionLabels[action]), element('td', String(count)))
    rows.push(row)
    warn ||= action === 'warn'
  }
  byId('preview-hits').replaceChildren(...rows)
  byId('preview-hits').closest('table').hidden = !rows.length
  byId('preview-result').hidden = false
  byId('preview-warn').hidden = !warn || result.blocked
  byId('preview-output').hidden = result.blocked
  if (!result.blocked) byId('preview-text').textContent = result.text
  setText(byId('preview-status'), result.blocked ? 'Blocked by this policy.' : rows.length ? 'Preview complete.' : 'No matches found.')
}

byId('preview-example').addEventListener('click', () => {
  const syntheticKey = 'sk-proj-' + 'demo_'.repeat(5)
  sampleField.value = `Contact casey@example.test about the staging service.\nAuthorization: Bearer ${syntheticKey}\nTest password: demo-password-only\nService URL: https://staging.internal`
  invalidatePreview()
  sampleField.focus()
})
sampleField.addEventListener('input', invalidatePreview)
byId('preview-run').addEventListener('click', async () => {
  clearPreviewResult()
  const revision = ++draftRevision
  const status = byId('preview-status')
  try {
    const text = sampleField.value
    if (!text || byteLength(text) > previewLimit) throw uiError('Enter a sample of 1–16,384 UTF-8 bytes.')
    const draft = currentConfig()
    // Preview aliases use an independent scope and need no saved mapping key.
    delete draft.mapping_key
    previewRunning = true
    updatePreviewControls()
    setText(status, 'Waiting for the host to run the preview…')
    const response = await request('content.preview', { config: draft, text })
    if (revision !== draftRevision) return
    if (!response.ok) throw uiError(response.error || 'Preview unavailable.')
    showPreview(response.result)
  } catch (error) {
    if (revision === draftRevision) showError(status, error)
  } finally {
    previewRunning = false
    if (revision !== draftRevision) setText(status, 'Run a new preview for the current draft and sample.')
    updatePreviewControls()
  }
})

for (const [id, button] of [['rules', 'add-rule'], ['exceptions', 'add-exception']]) {
  byId(button).addEventListener('click', () => {
    appendEntry(id).focus()
    updateEntryLabels(id)
    invalidatePreview()
  })
}

byId('action').addEventListener('input', () => { byId('apply-action').disabled = byId('action').value === 'preserve' })
byId('apply-action').addEventListener('click', () => {
  const select = byId('action')
  for (const kind of categoryRows.keys()) actions[kind] = select.value
  select.value = 'preserve'
  byId('apply-action').disabled = true
  updatePolicy()
  invalidatePreview()
})

for (const id of ['mode', 'secrets', 'personal', 'infrastructure', 'custom', 'words', ...detectors.map(({ name }) => name)]) {
  byId(id).addEventListener('input', updatePolicy)
}
tagField.addEventListener('input', () => { if (useDefaultNote) noteField.value = defaultPlaceholderNote() })
noteField.addEventListener('input', () => { useDefaultNote = noteField.value === defaultPlaceholderNote() })
byId('inject-placeholder-note').addEventListener('input', updatePlaceholderOptions)
settingsFields.addEventListener('input', (event) => { if (event.target.id !== 'action') invalidatePreview() })

function showStatus(result) {
  const status = result && typeof result === 'object' ? result : {}
  byId('status').dataset.state = status.healthy ? 'ok' : 'down'
  setText(byId('status'), status.healthy ? (status.message || 'Ready') : (status.message || 'Unavailable'))
  try {
    const snapshot = JSON.parse(status.status_json || '{}')
    setText(byId('model-status'), '{summary}', { summary: () => {
      if (!snapshot.models?.length) return ''
      const modes = { rules: 'Rules only', internal: 'Internal', external: 'External' }
      const states = { off: 'Off', untested: 'Untested', loading: 'Loading', ready: 'Ready', unavailable: 'Unavailable' }
      const mode = modes[snapshot.inference_mode]
      const state = states[snapshot.inference_state]
      const models = snapshot.models.map((name) => detectors.find((detector) => detector.name === name)?.label ?? name)
      return [mode ? t(mode) : snapshot.inference_mode, models.join(' + '), state ? t(state) : snapshot.inference_state].join(' · ')
    } })
    const count = (value) => Number(value || 0).toLocaleString(i18n.locale === 'zh' ? 'zh-CN' : 'en-US')
    const names = [['active', 'active {count}'], ['completed', 'completed {count}'], ['blocked', 'blocked {count}'], ['failed', 'failed {count}'], ['hits', 'detections {count}'], ['unresolved', 'unresolved placeholders {count}']]
    setText(byId('counts'), '{summary}', { summary: () => names.map(([key, label]) => t(label, { count: count(snapshot[key]) })).join(' · ') })
    const counters = [['cache_hits', 'memory hits {count}'], ['cache_shared', 'shared hits {count}'], ['cache_misses', 'misses {count}'], ['cache_joined', 'joined scans {count}']]
    setText(byId('cache-counts'), '{summary}', { summary: () => snapshot.models?.length ? counters.map(([key, label]) => t(label, { count: count(snapshot[key]) })).join(' · ') : '' })
  } catch {
    setText(byId('model-status'), '')
    setText(byId('counts'), '')
    setText(byId('cache-counts'), '')
  }
}

async function refreshStatus() {
  try {
    const response = await request('plugin.status')
    if (response.ok) showStatus(response.result)
    else {
      byId('status').dataset.state = 'down'
      setText(byId('status'), response.error || 'Status unavailable.')
    }
  } catch (error) {
    byId('status').dataset.state = 'down'
    showError(byId('status'), error)
  }
}

async function load() {
  try {
    const response = await request('config.load')
    if (!response.ok) throw uiError(response.error || 'Unable to load configuration.')
    display(response.config)
    previewSupported = response.content_preview === true
    settingsFields.disabled = Boolean(saveBlockedMessage)
    byId('save').disabled = Boolean(saveBlockedMessage)
    updatePreviewControls()
  } catch (error) {
    showError(byId('message'), error)
    setText(byId('preview-unavailable'), 'Preview requires a loaded configuration.')
  }
  await refreshStatus()
}

byId('save').addEventListener('click', async () => {
  const button = byId('save')
  button.disabled = true
  let saved = false
  setText(byId('message'), 'Saving…')
  try {
    const draft = currentConfig()
    saving = true
    settingsFields.disabled = true
    invalidatePreview()
    const response = await request('config.save', { config: draft })
    if (!response.ok) throw uiError(response.error || 'Configuration was not saved.')
    saved = true
    display(response.config)
    setText(byId('message'), 'Saved. Testing detection and encrypted storage…')
    const test = await request('config.test')
    if (!test.ok || !test.result?.success) throw uiError(test.result?.message || test.error || 'Configuration test failed.')
    setText(byId('message'), test.result.message || 'Configuration and encrypted storage test passed.')
    showStatus({ healthy: true, message: 'Configuration saved and tested.', status_json: test.result.status_json })
  } catch (error) {
    showError(byId('message'), error, saved)
  } finally {
    saving = false
    settingsFields.disabled = Boolean(saveBlockedMessage)
    button.disabled = Boolean(saveBlockedMessage)
    updatePreviewControls()
  }
})

window.addEventListener('beforeunload', () => {
  for (const item of pending.values()) item.reject(uiError('Configuration UI closed.'))
  localePort?.close()
  localePort = null
})

parent.postMessage({ source: 'sub2api-plugin-ui', bridge_token: token, type: 'sub2api.plugin.ready' }, '*')
void load()
const statusTimer = setInterval(() => { void refreshStatus() }, 15000)
window.addEventListener('beforeunload', () => clearInterval(statusTimer), { once: true })
