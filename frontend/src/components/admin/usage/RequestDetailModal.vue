<template>
  <BaseDialog
    :show="show"
    :title="t('usage.detail.title')"
    width="full"
    :close-on-click-outside="true"
    @close="emit('close')"
  >
    <div v-if="log" class="space-y-5 py-2">
      <!-- Hero: model chain + request context at a glance -->
      <div class="rounded-2xl border border-gray-200 bg-gray-50/60 p-5 dark:border-dark-700 dark:bg-dark-900/60">
        <div class="flex flex-wrap items-center gap-2">
          <template v-for="(model, index) in modelChain" :key="index">
            <span
              v-if="index > 0"
              class="text-gray-400"
              aria-hidden="true"
            >→</span>
            <span
              class="break-all font-mono text-base font-semibold"
              :class="index === 0 ? 'text-gray-900 dark:text-white' : 'text-primary-600 dark:text-primary-400'"
            >{{ model }}</span>
          </template>
          <span v-if="!modelChain.length" class="text-gray-400">—</span>
        </div>

        <div class="mt-3 flex flex-wrap items-center gap-x-5 gap-y-1.5 text-xs text-gray-500 dark:text-gray-400">
          <span v-if="log.created_at" class="inline-flex items-center gap-1.5">
            <Icon name="clock" size="xs" />
            {{ formatDateTime(log.created_at) }}
          </span>
          <span v-if="showUser && userLabel" data-testid="detail-user">{{ t('usage.detail.user') }}: {{ userLabel }}</span>
          <span v-if="apiKeyName">{{ t('usage.detail.apiKey') }}: {{ apiKeyName }}</span>
          <span v-if="groupName">{{ t('usage.detail.group') }}: {{ groupName }}</span>
        </div>
      </div>

      <section v-for="section in sections" :key="section.key" :data-testid="`detail-section-${section.key}`">
        <h4 class="mb-1.5 text-xs font-bold uppercase tracking-wider text-gray-400">
          {{ section.title }}
        </h4>
        <div class="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div
            v-for="tile in section.tiles"
            :key="tile.key"
            class="rounded-xl bg-gray-50 p-4 dark:bg-dark-900"
            :data-testid="`detail-tile-${tile.key}`"
          >
            <div class="text-xs font-bold uppercase tracking-wider text-gray-400">{{ tile.label }}</div>
            <div
              class="mt-1 break-all text-sm font-medium text-gray-900 dark:text-white"
              :class="tile.mono ? 'font-mono' : ''"
              :title="tile.title"
            >{{ tile.value }}</div>
          </div>
        </div>
      </section>
    </div>
  </BaseDialog>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import BaseDialog from '@/components/common/BaseDialog.vue'
import Icon from '@/components/icons/Icon.vue'
import { formatBytes, formatDateTime } from '@/utils/format'
import { formatMultiplier } from '@/utils/formatters'
import { getBillingModeLabel } from '@/utils/billingMode'
import { formatUsageOutputRate } from '@/utils/latencyHealth'
import { formatCacheHitRate } from '@/utils/usageMetrics'
import { getUsageServiceTierLabel } from '@/utils/usageServiceTier'
import { resolveUsageRequestType } from '@/utils/usageRequestType'
import type { AdminUsageLog, UsageLog } from '@/types'

interface Props {
  show: boolean
  log: UsageLog | AdminUsageLog | null
  showUser?: boolean
}

interface DetailTile {
  key: string
  label: string
  value: string
  title?: string
  mono?: boolean
}

interface DetailSection {
  key: string
  title: string
  tiles: DetailTile[]
}

const props = withDefaults(defineProps<Props>(), {
  showUser: false
})
const emit = defineEmits<{ close: [] }>()
const { t } = useI18n()

const log = computed(() => props.log)
const adminLog = computed(() => props.log as AdminUsageLog | null)

const formatDurationMs = (ms: number | null | undefined): string => {
  if (ms == null || !Number.isFinite(ms)) return '—'
  if (ms < 1000) return `${Math.round(ms)} ms`
  if (ms < 60_000) return `${(ms / 1000).toFixed(2)} s`
  const totalSec = Math.round(ms / 1000)
  if (totalSec < 3600) return `${Math.floor(totalSec / 60)}m ${totalSec % 60}s`
  return `${Math.floor(totalSec / 3600)}h ${Math.floor((totalSec % 3600) / 60)}m`
}

const formatCost = (value: number | null | undefined): string => `$${(value ?? 0).toFixed(6)}`

const trimOrNull = (value: string | null | undefined): string | null => {
  const trimmed = value?.trim()
  return trimmed ? trimmed : null
}

const modelChain = computed<string[]>(() => {
  const current = log.value
  if (!current) return []
  const chain: string[] = []
  const push = (model: string | null | undefined) => {
    const value = trimOrNull(model)
    if (value && chain[chain.length - 1] !== value) chain.push(value)
  }
  push(current.model)
  if (props.showUser) {
    const admin = adminLog.value
    push(admin?.upstream_model)
    push(admin?.upstream_response_model)
  } else {
    push(current.response_model)
  }
  return chain
})

const userLabel = computed(() => {
  const current = log.value
  if (!current) return ''
  return current.user?.email || (current.user_id != null ? `#${current.user_id}` : '')
})

const apiKeyName = computed(() => trimOrNull(log.value?.api_key?.name))
const groupName = computed(() => trimOrNull(log.value?.group?.name))

const requestTypeLabel = computed(() => {
  const current = log.value
  if (!current) return '—'
  const requestType = resolveUsageRequestType(current)
  if (requestType === 'cyber') return t('usage.cyber')
  if (requestType === 'live') return t('usage.live')
  if (requestType === 'ws_v2') return t('usage.ws')
  if (requestType === 'stream') return t('usage.stream')
  if (requestType === 'sync') return t('usage.sync')
  return t('usage.unknown')
})

const sections = computed<DetailSection[]>(() => {
  const current = log.value
  if (!current) return []
  const admin = adminLog.value
  const result: DetailSection[] = []

  // Timings
  result.push({
    key: 'timings',
    title: t('usage.detail.sections.timings'),
    tiles: [
      { key: 'duration', label: t('usage.detail.duration'), value: formatDurationMs(current.duration_ms) },
      { key: 'ttfb', label: t('usage.detail.ttfb'), value: formatDurationMs(current.ttfb_ms) },
      { key: 'first_token', label: t('usage.detail.firstToken'), value: formatDurationMs(current.first_token_ms) },
      { key: 'first_text', label: t('usage.detail.firstText'), value: formatDurationMs(current.first_text_ms) },
      { key: 'first_reasoning', label: t('usage.detail.firstReasoning'), value: formatDurationMs(current.first_reasoning_ms) },
      { key: 'output_tps', label: t('usage.detail.outputTps'), value: formatUsageOutputRate(current) },
    ],
  })

  // Tokens
  const tokenTiles: DetailTile[] = [
    { key: 'input_tokens', label: t('usage.detail.inputTokens'), value: (current.input_tokens ?? 0).toLocaleString() },
    { key: 'output_tokens', label: t('usage.detail.outputTokens'), value: (current.output_tokens ?? 0).toLocaleString() },
  ]
  if (current.reasoning_tokens != null) {
    tokenTiles.push({
      key: 'reasoning_tokens',
      label: t('usage.detail.reasoningTokens'),
      value: current.reasoning_tokens.toLocaleString(),
    })
  }
  tokenTiles.push(
    { key: 'cache_read_tokens', label: t('usage.detail.cacheReadTokens'), value: (current.cache_read_tokens ?? 0).toLocaleString() },
    { key: 'cache_creation_tokens', label: t('usage.detail.cacheCreationTokens'), value: (current.cache_creation_tokens ?? 0).toLocaleString() },
  )
  const cacheBuckets: Array<{ key: string; label: string; tokens: number | null | undefined }> = [
    { key: 'cache_creation_5m', label: t('usage.detail.cacheCreation5m'), tokens: current.cache_creation_5m_tokens },
    { key: 'cache_creation_1h', label: t('usage.detail.cacheCreation1h'), tokens: current.cache_creation_1h_tokens },
    { key: 'cache_creation_30m', label: t('usage.detail.cacheCreation30m'), tokens: current.cache_creation_30m_tokens },
    { key: 'cache_creation_12h', label: t('usage.detail.cacheCreation12h'), tokens: current.cache_creation_12h_tokens },
  ]
  for (const bucket of cacheBuckets) {
    if ((bucket.tokens ?? 0) > 0) {
      tokenTiles.push({ key: bucket.key, label: bucket.label, value: (bucket.tokens ?? 0).toLocaleString() })
    }
  }
  tokenTiles.push({ key: 'cache_hit_rate', label: t('usage.detail.cacheHitRate'), value: formatCacheHitRate(current) })
  if ((current.image_input_tokens ?? 0) > 0) {
    tokenTiles.push({
      key: 'image_input_tokens',
      label: t('usage.detail.imageInputTokens'),
      value: current.image_input_tokens.toLocaleString(),
    })
  }
  if ((current.image_output_tokens ?? 0) > 0) {
    tokenTiles.push({
      key: 'image_output_tokens',
      label: t('usage.detail.imageOutputTokens'),
      value: current.image_output_tokens.toLocaleString(),
    })
  }
  result.push({ key: 'tokens', title: t('usage.detail.sections.tokens'), tiles: tokenTiles })

  // Sizes
  const sizeTiles: DetailTile[] = []
  const addBytes = (key: string, label: string, bytes: number | null | undefined) => {
    if (bytes == null || !Number.isFinite(bytes)) return
    sizeTiles.push({
      key,
      label,
      value: formatBytes(bytes),
      title: `${bytes.toLocaleString()} bytes`,
    })
  }
  addBytes('request_bytes', t('usage.detail.requestBytes'), current.request_bytes)
  addBytes('upstream_bytes', t('usage.detail.upstreamBytes'), current.upstream_bytes)
  addBytes('response_bytes', t('usage.detail.responseBytes'), current.response_bytes)
  if (sizeTiles.length) {
    result.push({ key: 'sizes', title: t('usage.detail.sections.sizes'), tiles: sizeTiles })
  }

  // Cost
  const costTiles: DetailTile[] = [
    { key: 'total_cost', label: t('usage.detail.totalCost'), value: formatCost(current.total_cost) },
    { key: 'actual_cost', label: t('usage.detail.actualCost'), value: formatCost(current.actual_cost) },
  ]
  if ((current.input_cost ?? 0) > 0) {
    costTiles.push({ key: 'input_cost', label: t('usage.detail.inputCost'), value: formatCost(current.input_cost) })
  }
  if ((current.output_cost ?? 0) > 0) {
    costTiles.push({ key: 'output_cost', label: t('usage.detail.outputCost'), value: formatCost(current.output_cost) })
  }
  if ((current.cache_creation_cost ?? 0) > 0) {
    costTiles.push({ key: 'cache_creation_cost', label: t('usage.detail.cacheCreationCost'), value: formatCost(current.cache_creation_cost) })
  }
  if ((current.cache_read_cost ?? 0) > 0) {
    costTiles.push({ key: 'cache_read_cost', label: t('usage.detail.cacheReadCost'), value: formatCost(current.cache_read_cost) })
  }
  costTiles.push({
    key: 'rate_multiplier',
    label: t('usage.detail.rateMultiplier'),
    value: `${formatMultiplier(current.rate_multiplier ?? 1)}x`,
  })
  if (current.billing_mode) {
    costTiles.push({
      key: 'billing_mode',
      label: t('usage.detail.billingMode'),
      value: getBillingModeLabel(current.billing_mode, t),
    })
  }
  if (props.showUser && trimOrNull(admin?.billing_tier)) {
    costTiles.push({ key: 'billing_tier', label: t('usage.detail.billingTier'), value: admin!.billing_tier! })
  }
  if (trimOrNull(current.service_tier)) {
    costTiles.push({
      key: 'service_tier',
      label: t('usage.detail.serviceTier'),
      value: getUsageServiceTierLabel(current.service_tier, t),
    })
  }
  if (current.long_context_billing_applied) {
    costTiles.push({
      key: 'long_context_billing',
      label: t('usage.detail.longContextBilling'),
      value: t('usage.detail.yes'),
    })
  }
  if (props.showUser && admin?.account_rate_multiplier != null) {
    costTiles.push({
      key: 'account_rate_multiplier',
      label: t('usage.detail.accountRateMultiplier'),
      value: `${formatMultiplier(admin.account_rate_multiplier)}x`,
    })
  }
  if (props.showUser && admin?.account_stats_cost != null) {
    costTiles.push({
      key: 'account_stats_cost',
      label: t('usage.detail.accountStatsCost'),
      value: formatCost(admin.account_stats_cost),
    })
  }
  result.push({ key: 'cost', title: t('usage.detail.sections.cost'), tiles: costTiles })

  // Request
  const requestTiles: DetailTile[] = []
  if (trimOrNull(current.request_id)) {
    requestTiles.push({ key: 'request_id', label: t('usage.detail.requestId'), value: current.request_id, mono: true })
  }
  if (props.showUser && trimOrNull(admin?.upstream_request_id)) {
    requestTiles.push({ key: 'upstream_request_id', label: t('usage.detail.upstreamRequestId'), value: admin!.upstream_request_id!, mono: true })
  }
  if (trimOrNull(current.session_id)) {
    requestTiles.push({ key: 'session_id', label: t('usage.detail.sessionId'), value: current.session_id!, mono: true })
  }
  requestTiles.push(
    { key: 'request_type', label: t('usage.detail.requestType'), value: requestTypeLabel.value },
    { key: 'stream', label: t('usage.detail.stream'), value: current.stream ? t('usage.detail.yes') : t('usage.detail.no') },
  )
  if (trimOrNull(current.inbound_endpoint)) {
    requestTiles.push({ key: 'inbound_endpoint', label: t('usage.detail.inboundEndpoint'), value: current.inbound_endpoint!, mono: true })
  }
  if (props.showUser && trimOrNull(current.upstream_endpoint)) {
    requestTiles.push({ key: 'upstream_endpoint', label: t('usage.detail.upstreamEndpoint'), value: current.upstream_endpoint!, mono: true })
  }
  if (trimOrNull(current.stop_reason)) {
    requestTiles.push({ key: 'stop_reason', label: t('usage.detail.stopReason'), value: current.stop_reason! })
  }
  if (trimOrNull(current.user_agent)) {
    requestTiles.push({ key: 'user_agent', label: t('usage.detail.userAgent'), value: current.user_agent! })
  }
  if (trimOrNull(current.ip_address)) {
    requestTiles.push({ key: 'ip_address', label: t('usage.detail.ipAddress'), value: current.ip_address!, mono: true })
  }
  if (props.showUser && admin?.channel_id != null) {
    requestTiles.push({ key: 'channel_id', label: t('usage.detail.channelId'), value: String(admin.channel_id), mono: true })
  }
  if (props.showUser && trimOrNull(admin?.model_mapping_chain)) {
    requestTiles.push({ key: 'model_mapping_chain', label: t('usage.detail.modelMappingChain'), value: admin!.model_mapping_chain!, mono: true })
  }
  result.push({ key: 'request', title: t('usage.detail.sections.request'), tiles: requestTiles })

  return result
})
</script>
