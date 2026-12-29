<template>
  <div :class="flat ? '' : 'card overflow-hidden'">
    <div class="space-y-6 p-4">
      <p v-if="error" data-testid="live-error" class="text-sm text-rose-600 dark:text-rose-400">
        {{ t('usage.livePanel.loadFailed') }}
      </p>

      <section data-testid="live-section">
        <h3 class="mb-2 text-sm font-semibold text-gray-900 dark:text-white">
          {{ t('usage.livePanel.liveTitle', { count: live.length }) }}
        </h3>
        <div class="overflow-x-auto rounded-lg border border-gray-200 dark:border-dark-700">
          <table class="w-full table-fixed divide-y divide-gray-200 dark:divide-dark-700">
            <colgroup>
              <col class="w-20" />
              <col class="w-28" />
              <col v-if="showUser" class="w-24" />
              <col v-if="showAccount" class="w-32" />
              <col class="w-24" />
              <col class="w-44" />
              <col class="w-24" />
              <col class="w-24" />
              <col class="w-44" />
              <col class="w-20" />
              <col class="w-24" />
              <col class="w-24" />
            </colgroup>
            <thead class="bg-gray-50 dark:bg-dark-800">
              <tr>
                <th scope="col" class="px-3 py-2 text-left text-xs font-medium uppercase tracking-wider text-gray-500 dark:text-dark-400">
                  {{ t('usage.livePanel.status') }}
                </th>
                <th scope="col" class="px-3 py-2 text-left text-xs font-medium uppercase tracking-wider text-gray-500 dark:text-dark-400">
                  {{ t('usage.apiKeyFilter') }}
                </th>
                <th v-if="showUser" scope="col" class="px-3 py-2 text-left text-xs font-medium uppercase tracking-wider text-gray-500 dark:text-dark-400">
                  {{ t('admin.usage.user') }}
                </th>
                <th v-if="showAccount" scope="col" class="px-3 py-2 text-left text-xs font-medium uppercase tracking-wider text-gray-500 dark:text-dark-400">
                  {{ t('admin.usage.account') }}
                </th>
                <th scope="col" class="px-3 py-2 text-left text-xs font-medium uppercase tracking-wider text-gray-500 dark:text-dark-400">
                  {{ t('admin.usage.group') }}
                </th>
                <th scope="col" class="px-3 py-2 text-left text-xs font-medium uppercase tracking-wider text-gray-500 dark:text-dark-400">
                  {{ t('usage.model') }}
                </th>
                <th scope="col" class="px-3 py-2 text-left text-xs font-medium uppercase tracking-wider text-gray-500 dark:text-dark-400">
                  {{ t('usage.reasoningEffort') }}
                </th>
                <th scope="col" class="px-3 py-2 text-left text-xs font-medium uppercase tracking-wider text-gray-500 dark:text-dark-400">
                  {{ t('usage.type') }}
                </th>
                <th scope="col" class="px-3 py-2 text-left text-xs font-medium uppercase tracking-wider text-gray-500 dark:text-dark-400">
                  {{ t('usage.tokens') }}
                </th>
                <th scope="col" class="px-3 py-2 text-left text-xs font-medium uppercase tracking-wider text-gray-500 dark:text-dark-400">
                  {{ t('usage.livePanel.ttft') }}
                </th>
                <th scope="col" class="px-3 py-2 text-left text-xs font-medium uppercase tracking-wider text-gray-500 dark:text-dark-400">
                  {{ t('usage.duration') }}
                </th>
                <th scope="col" class="px-3 py-2 text-left text-xs font-medium uppercase tracking-wider text-gray-500 dark:text-dark-400">
                  {{ t('usage.livePanel.tps') }}
                </th>
              </tr>
            </thead>
            <tbody class="divide-y divide-gray-200 bg-white dark:divide-dark-700 dark:bg-dark-900">
              <tr v-if="initialLoading">
                <td :colspan="liveColumnCount" class="px-3 py-8 text-center text-sm text-gray-500 dark:text-dark-400">
                  {{ t('usage.livePanel.loading') }}
                </td>
              </tr>
              <tr v-else-if="live.length === 0">
                <td :colspan="liveColumnCount" class="px-3 py-8 text-center text-sm text-gray-500 dark:text-dark-400">
                  {{ t('usage.livePanel.noLive') }}
                </td>
              </tr>
              <template v-else>
              <tr
                v-for="row in live"
                :key="row.request_id"
                data-testid="live-row"
                class="hover:bg-gray-50 dark:hover:bg-dark-800"
              >
                <td class="whitespace-nowrap px-3 py-2.5">
                  <span
                    data-testid="live-indicator"
                    class="relative inline-flex h-2.5 w-2.5"
                    :title="t('usage.livePanel.live')"
                  >
                    <span class="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-60"></span>
                    <span class="relative inline-flex h-2.5 w-2.5 rounded-full bg-emerald-500"></span>
                  </span>
                </td>
                <td data-testid="cell-api-key" class="truncate px-3 py-2.5 text-sm text-gray-900 dark:text-gray-100" :title="row.api_key_name || undefined">
                  {{ row.api_key_name || DASH }}
                </td>
                <td v-if="showUser" data-testid="cell-user" class="truncate px-3 py-2.5 text-sm text-gray-900 dark:text-gray-100" :title="row.user_name || undefined">
                  {{ row.user_name || DASH }}
                </td>
                <td v-if="showAccount" data-testid="cell-account" class="truncate px-3 py-2.5 text-sm text-gray-900 dark:text-gray-100" :title="row.account_name || undefined">
                  {{ row.account_name || (row.account_id ? `#${row.account_id}` : DASH) }}
                </td>
                <td data-testid="cell-group" class="truncate px-3 py-2.5 text-sm text-gray-900 dark:text-gray-100" :title="row.group_name || undefined">
                  <span v-if="row.group_name" class="inline-flex max-w-full items-center rounded px-2 py-0.5 text-xs font-medium bg-indigo-100 text-indigo-800 dark:bg-indigo-900 dark:text-indigo-200">
                    <span class="truncate">{{ row.group_name }}</span>
                  </span>
                  <span v-else class="text-sm text-gray-400 dark:text-gray-500">-</span>
                </td>
                <td data-testid="cell-model" class="truncate px-3 py-2.5 text-sm text-gray-900 dark:text-gray-100" :title="row.model || undefined">
                  {{ row.model || DASH }}
                </td>
                <td data-testid="cell-effort" class="truncate px-3 py-2.5 text-sm text-gray-900 dark:text-white" :title="row.reasoning_effort?.trim() || undefined">
                  {{ formatReasoningEffort(row.reasoning_effort) }}
                </td>
                <td data-testid="cell-type" class="whitespace-nowrap px-3 py-2.5 text-sm text-gray-900 dark:text-gray-100">
                  <span v-if="row.request_type" class="inline-flex items-center rounded px-2 py-0.5 text-xs font-medium" :class="typeBadgeClass(row)">
                    {{ formatTypeLabel(row) }}
                  </span>
                  <template v-else>{{ DASH }}</template>
                </td>
                <td data-testid="cell-tokens" class="truncate px-3 py-2.5 text-sm tabular-nums text-gray-900 dark:text-gray-100" :title="formatTokens(row, true)">
                  {{ formatTokens(row, true) }}
                </td>
                <td data-testid="cell-ttft" class="truncate px-3 py-2.5 text-sm tabular-nums text-gray-900 dark:text-gray-100">
                  {{ formatFirstToken(row.first_token_ms) }}
                </td>
                <td data-testid="cell-duration" class="truncate px-3 py-2.5 text-sm tabular-nums text-gray-900 dark:text-gray-100">
                  {{ formatDuration(row.duration_ms) }}
                </td>
                <td data-testid="cell-tps" class="truncate px-3 py-2.5 text-sm tabular-nums text-gray-900 dark:text-gray-100">
                  {{ formatTps(row, true) }}
                </td>
              </tr>
              </template>
            </tbody>
          </table>
        </div>
      </section>

      <section data-testid="recent-section">
        <h3 class="mb-2 text-sm font-semibold text-gray-900 dark:text-white">
          {{ t('usage.livePanel.recentTitle') }}
        </h3>
        <div class="overflow-x-auto rounded-lg border border-gray-200 dark:border-dark-700">
          <table class="w-full table-fixed divide-y divide-gray-200 dark:divide-dark-700">
            <colgroup>
              <col class="w-20" />
              <col class="w-20" />
              <col class="w-28" />
              <col v-if="showUser" class="w-24" />
              <col v-if="showAccount" class="w-32" />
              <col class="w-24" />
              <col class="w-44" />
              <col class="w-24" />
              <col class="w-24" />
              <col class="w-44" />
              <col class="w-20" />
              <col class="w-24" />
              <col class="w-24" />
            </colgroup>
            <thead class="bg-gray-50 dark:bg-dark-800">
              <tr>
                <th scope="col" class="px-3 py-2 text-left text-xs font-medium uppercase tracking-wider text-gray-500 dark:text-dark-400">
                  {{ t('usage.livePanel.time') }}
                </th>
                <th scope="col" class="px-3 py-2 text-left text-xs font-medium uppercase tracking-wider text-gray-500 dark:text-dark-400">
                  {{ t('usage.livePanel.status') }}
                </th>
                <th scope="col" class="px-3 py-2 text-left text-xs font-medium uppercase tracking-wider text-gray-500 dark:text-dark-400">
                  {{ t('usage.apiKeyFilter') }}
                </th>
                <th v-if="showUser" scope="col" class="px-3 py-2 text-left text-xs font-medium uppercase tracking-wider text-gray-500 dark:text-dark-400">
                  {{ t('admin.usage.user') }}
                </th>
                <th v-if="showAccount" scope="col" class="px-3 py-2 text-left text-xs font-medium uppercase tracking-wider text-gray-500 dark:text-dark-400">
                  {{ t('admin.usage.account') }}
                </th>
                <th scope="col" class="px-3 py-2 text-left text-xs font-medium uppercase tracking-wider text-gray-500 dark:text-dark-400">
                  {{ t('admin.usage.group') }}
                </th>
                <th scope="col" class="px-3 py-2 text-left text-xs font-medium uppercase tracking-wider text-gray-500 dark:text-dark-400">
                  {{ t('usage.model') }}
                </th>
                <th scope="col" class="px-3 py-2 text-left text-xs font-medium uppercase tracking-wider text-gray-500 dark:text-dark-400">
                  {{ t('usage.reasoningEffort') }}
                </th>
                <th scope="col" class="px-3 py-2 text-left text-xs font-medium uppercase tracking-wider text-gray-500 dark:text-dark-400">
                  {{ t('usage.type') }}
                </th>
                <th scope="col" class="px-3 py-2 text-left text-xs font-medium uppercase tracking-wider text-gray-500 dark:text-dark-400">
                  {{ t('usage.tokens') }}
                </th>
                <th scope="col" class="px-3 py-2 text-left text-xs font-medium uppercase tracking-wider text-gray-500 dark:text-dark-400">
                  {{ t('usage.livePanel.ttft') }}
                </th>
                <th scope="col" class="px-3 py-2 text-left text-xs font-medium uppercase tracking-wider text-gray-500 dark:text-dark-400">
                  {{ t('usage.duration') }}
                </th>
                <th scope="col" class="px-3 py-2 text-left text-xs font-medium uppercase tracking-wider text-gray-500 dark:text-dark-400">
                  {{ t('usage.livePanel.tps') }}
                </th>
              </tr>
            </thead>
            <tbody class="divide-y divide-gray-200 bg-white dark:divide-dark-700 dark:bg-dark-900">
              <tr v-if="initialLoading">
                <td :colspan="recentColumnCount" class="px-3 py-8 text-center text-sm text-gray-500 dark:text-dark-400">
                  {{ t('usage.livePanel.loading') }}
                </td>
              </tr>
              <tr v-else-if="recentRows.length === 0">
                <td :colspan="recentColumnCount" class="px-3 py-8 text-center text-sm text-gray-500 dark:text-dark-400">
                  {{ t('usage.livePanel.noRecent') }}
                </td>
              </tr>
              <template v-else>
              <tr
                v-for="row in recentRows"
                :key="row.request_id"
                data-testid="recent-row"
                class="hover:bg-gray-50 dark:hover:bg-dark-800"
              >
                <td data-testid="cell-time" class="truncate px-3 py-2.5 text-sm tabular-nums text-gray-900 dark:text-gray-100" :title="formatDateTime(row.started_at) || undefined">
                  {{ formatTime(row.started_at) || DASH }}
                </td>
                <td class="whitespace-nowrap px-3 py-2.5">
                  <span
                    v-if="row.failed"
                    data-testid="failed-badge"
                    class="inline-flex items-center rounded px-1.5 py-0.5 text-xs font-medium ring-1 ring-inset bg-rose-50 text-rose-600 ring-rose-200 dark:bg-rose-500/10 dark:text-rose-400 dark:ring-rose-500/30"
                  >
                    {{ t('usage.livePanel.failed') }}
                  </span>
                  <span
                    v-else
                    data-testid="done-indicator"
                    class="inline-flex text-gray-400 dark:text-dark-400"
                    :title="t('usage.livePanel.done')"
                  >
                    <svg class="h-4 w-4" fill="none" stroke="currentColor" viewBox="0 0 24 24" stroke-width="1.5" aria-hidden="true">
                      <path stroke-linecap="round" stroke-linejoin="round" d="M4.5 12.75l6 6 9-13.5" />
                    </svg>
                  </span>
                </td>
                <td data-testid="cell-api-key" class="truncate px-3 py-2.5 text-sm text-gray-900 dark:text-gray-100" :title="row.api_key_name || undefined">
                  {{ row.api_key_name || DASH }}
                </td>
                <td v-if="showUser" data-testid="cell-user" class="truncate px-3 py-2.5 text-sm text-gray-900 dark:text-gray-100" :title="row.user_name || undefined">
                  {{ row.user_name || DASH }}
                </td>
                <td v-if="showAccount" data-testid="cell-account" class="truncate px-3 py-2.5 text-sm text-gray-900 dark:text-gray-100" :title="row.account_name || undefined">
                  {{ row.account_name || (row.account_id ? `#${row.account_id}` : DASH) }}
                </td>
                <td data-testid="cell-group" class="truncate px-3 py-2.5 text-sm text-gray-900 dark:text-gray-100" :title="row.group_name || undefined">
                  <span v-if="row.group_name" class="inline-flex max-w-full items-center rounded px-2 py-0.5 text-xs font-medium bg-indigo-100 text-indigo-800 dark:bg-indigo-900 dark:text-indigo-200">
                    <span class="truncate">{{ row.group_name }}</span>
                  </span>
                  <span v-else class="text-sm text-gray-400 dark:text-gray-500">-</span>
                </td>
                <td data-testid="cell-model" class="truncate px-3 py-2.5 text-sm text-gray-900 dark:text-gray-100" :title="row.model || undefined">
                  {{ row.model || DASH }}
                </td>
                <td data-testid="cell-effort" class="truncate px-3 py-2.5 text-sm text-gray-900 dark:text-white" :title="row.reasoning_effort?.trim() || undefined">
                  {{ formatReasoningEffort(row.reasoning_effort) }}
                </td>
                <td data-testid="cell-type" class="whitespace-nowrap px-3 py-2.5 text-sm text-gray-900 dark:text-gray-100">
                  <span v-if="row.request_type" class="inline-flex items-center rounded px-2 py-0.5 text-xs font-medium" :class="typeBadgeClass(row)">
                    {{ formatTypeLabel(row) }}
                  </span>
                  <template v-else>{{ DASH }}</template>
                </td>
                <td data-testid="cell-tokens" class="truncate px-3 py-2.5 text-sm tabular-nums text-gray-900 dark:text-gray-100" :title="formatTokens(row, false)">
                  {{ formatTokens(row, false) }}
                </td>
                <td data-testid="cell-ttft" class="truncate px-3 py-2.5 text-sm tabular-nums text-gray-900 dark:text-gray-100">
                  {{ formatFirstToken(row.first_token_ms) }}
                </td>
                <td data-testid="cell-duration" class="truncate px-3 py-2.5 text-sm tabular-nums text-gray-900 dark:text-gray-100">
                  {{ formatDuration(row.duration_ms) }}
                </td>
                <td data-testid="cell-tps" class="truncate px-3 py-2.5 text-sm tabular-nums text-gray-900 dark:text-gray-100">
                  {{ formatTps(row, false) }}
                </td>
              </tr>
              </template>
            </tbody>
          </table>
        </div>
      </section>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import type { LiveRequestItem } from '@/api/usage'
import { formatDateTime, formatReasoningEffort, formatTime, formatTokensK } from '@/utils/format'
import { requestTypeBadgeClass, requestTypeLabelKey } from '@/utils/errorBadges'
import { resolveUsageRequestType } from '@/utils/usageRequestType'

const { t } = useI18n()

const props = withDefaults(
  defineProps<{
    live: LiveRequestItem[]
    recent: LiveRequestItem[]
    showUser?: boolean
    showAccount?: boolean
    loading?: boolean
    error?: boolean
    flat?: boolean
  }>(),
  {
    showUser: false,
    showAccount: false,
    loading: false,
    error: false,
    flat: false,
  }
)

const DASH = '—'

const liveColumnCount = computed(() => 10 + Number(props.showUser) + Number(props.showAccount))
const recentColumnCount = computed(() => liveColumnCount.value + 1)
const recentRows = computed(() => props.recent.slice(0, 10))
const initialLoading = computed(
  () => props.loading && props.live.length === 0 && props.recent.length === 0 && !props.error
)

const formatDuration = (ms: number | null | undefined): string => {
  if (ms == null || !Number.isFinite(ms)) return DASH
  if (ms < 1000) return `${Math.round(ms)}ms`
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)}s`
  const totalSec = Math.round(ms / 1000)
  if (totalSec < 3600) return `${Math.floor(totalSec / 60)}m ${totalSec % 60}s`
  return `${Math.floor(totalSec / 3600)}h ${Math.floor((totalSec % 3600) / 60)}m`
}

const formatFirstToken = (ms: number | null | undefined): string =>
  ms == null ? DASH : formatDuration(ms)

const formatTokens = (row: LiveRequestItem, isLive: boolean): string => {
  const parts: string[] = []
  if (isLive) {
    if (row.input_tokens != null) parts.push(`in ${formatTokensK(row.input_tokens)}`)
    if (row.est_output_tokens > 0) parts.push(`≈ ${formatTokensK(row.est_output_tokens)} out`)
    return parts.length > 0 ? parts.join(' · ') : DASH
  }
  const output = row.output_tokens ?? (row.est_output_tokens > 0 ? row.est_output_tokens : null)
  if (row.input_tokens != null) parts.push(`in ${formatTokensK(row.input_tokens)}`)
  if (output != null) parts.push(`out ${formatTokensK(output)}`)
  return parts.length > 0 ? parts.join(' · ') : DASH
}

const formatTps = (row: LiveRequestItem, isLive: boolean): string => {
  if (row.output_tps == null) return DASH
  const value = `${row.output_tps.toFixed(1)} tok/s`
  return isLive ? `≈ ${value}` : value
}

const formatTypeLabel = (row: LiveRequestItem): string =>
  t(requestTypeLabelKey(resolveUsageRequestType(row)))

const typeBadgeClass = (row: LiveRequestItem): string =>
  requestTypeBadgeClass(resolveUsageRequestType(row))
</script>
