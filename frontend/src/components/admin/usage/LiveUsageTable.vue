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
          <table class="min-w-full divide-y divide-gray-200 dark:divide-dark-700">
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
                <td :colspan="columnCount" class="px-3 py-8 text-center text-sm text-gray-500 dark:text-dark-400">
                  {{ t('usage.livePanel.loading') }}
                </td>
              </tr>
              <tr v-else-if="live.length === 0">
                <td :colspan="columnCount" class="px-3 py-8 text-center text-sm text-gray-500 dark:text-dark-400">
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
                <td data-testid="cell-api-key" class="whitespace-nowrap px-3 py-2.5 text-sm text-gray-900 dark:text-gray-100">
                  {{ row.api_key_name || DASH }}
                </td>
                <td v-if="showUser" data-testid="cell-user" class="whitespace-nowrap px-3 py-2.5 text-sm text-gray-900 dark:text-gray-100">
                  {{ row.user_name || DASH }}
                </td>
                <td data-testid="cell-group" class="whitespace-nowrap px-3 py-2.5 text-sm text-gray-900 dark:text-gray-100">
                  {{ row.group_name || DASH }}
                </td>
                <td data-testid="cell-model" class="whitespace-nowrap px-3 py-2.5 text-sm text-gray-900 dark:text-gray-100">
                  {{ row.model || DASH }}
                </td>
                <td data-testid="cell-effort" class="whitespace-nowrap px-3 py-2.5 text-sm text-gray-900 dark:text-gray-100">
                  {{ row.reasoning_effort?.trim() || DASH }}
                </td>
                <td data-testid="cell-type" class="whitespace-nowrap px-3 py-2.5 text-sm text-gray-900 dark:text-gray-100">
                  {{ formatType(row) }}
                </td>
                <td data-testid="cell-tokens" class="whitespace-nowrap px-3 py-2.5 text-sm tabular-nums text-gray-900 dark:text-gray-100">
                  {{ formatTokens(row, true) }}
                </td>
                <td data-testid="cell-ttft" class="whitespace-nowrap px-3 py-2.5 text-sm tabular-nums text-gray-900 dark:text-gray-100">
                  {{ formatFirstToken(row.first_token_ms) }}
                </td>
                <td data-testid="cell-duration" class="whitespace-nowrap px-3 py-2.5 text-sm tabular-nums text-gray-900 dark:text-gray-100">
                  {{ formatDuration(row.duration_ms) }}
                </td>
                <td data-testid="cell-tps" class="whitespace-nowrap px-3 py-2.5 text-sm tabular-nums text-gray-900 dark:text-gray-100">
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
          <table class="min-w-full divide-y divide-gray-200 dark:divide-dark-700">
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
                <td :colspan="columnCount" class="px-3 py-8 text-center text-sm text-gray-500 dark:text-dark-400">
                  {{ t('usage.livePanel.loading') }}
                </td>
              </tr>
              <tr v-else-if="recentRows.length === 0">
                <td :colspan="columnCount" class="px-3 py-8 text-center text-sm text-gray-500 dark:text-dark-400">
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
                <td data-testid="cell-api-key" class="whitespace-nowrap px-3 py-2.5 text-sm text-gray-900 dark:text-gray-100">
                  {{ row.api_key_name || DASH }}
                </td>
                <td v-if="showUser" data-testid="cell-user" class="whitespace-nowrap px-3 py-2.5 text-sm text-gray-900 dark:text-gray-100">
                  {{ row.user_name || DASH }}
                </td>
                <td data-testid="cell-group" class="whitespace-nowrap px-3 py-2.5 text-sm text-gray-900 dark:text-gray-100">
                  {{ row.group_name || DASH }}
                </td>
                <td data-testid="cell-model" class="whitespace-nowrap px-3 py-2.5 text-sm text-gray-900 dark:text-gray-100">
                  {{ row.model || DASH }}
                </td>
                <td data-testid="cell-effort" class="whitespace-nowrap px-3 py-2.5 text-sm text-gray-900 dark:text-gray-100">
                  {{ row.reasoning_effort?.trim() || DASH }}
                </td>
                <td data-testid="cell-type" class="whitespace-nowrap px-3 py-2.5 text-sm text-gray-900 dark:text-gray-100">
                  {{ formatType(row) }}
                </td>
                <td data-testid="cell-tokens" class="whitespace-nowrap px-3 py-2.5 text-sm tabular-nums text-gray-900 dark:text-gray-100">
                  {{ formatTokens(row, false) }}
                </td>
                <td data-testid="cell-ttft" class="whitespace-nowrap px-3 py-2.5 text-sm tabular-nums text-gray-900 dark:text-gray-100">
                  {{ formatFirstToken(row.first_token_ms) }}
                </td>
                <td data-testid="cell-duration" class="whitespace-nowrap px-3 py-2.5 text-sm tabular-nums text-gray-900 dark:text-gray-100">
                  {{ formatDuration(row.duration_ms) }}
                </td>
                <td data-testid="cell-tps" class="whitespace-nowrap px-3 py-2.5 text-sm tabular-nums text-gray-900 dark:text-gray-100">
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

const { t } = useI18n()

const props = withDefaults(
  defineProps<{
    live: LiveRequestItem[]
    recent: LiveRequestItem[]
    showUser?: boolean
    loading?: boolean
    error?: boolean
    flat?: boolean
  }>(),
  {
    showUser: false,
    loading: false,
    error: false,
    flat: false,
  }
)

const DASH = '—'

const columnCount = computed(() => (props.showUser ? 11 : 10))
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
    if (row.input_tokens != null) parts.push(`in ${row.input_tokens}`)
    if (row.est_output_tokens > 0) parts.push(`≈ ${row.est_output_tokens} out`)
    return parts.length > 0 ? parts.join(' · ') : DASH
  }
  const output = row.output_tokens ?? (row.est_output_tokens > 0 ? row.est_output_tokens : null)
  if (row.input_tokens != null) parts.push(`in ${row.input_tokens}`)
  if (output != null) parts.push(`out ${output}`)
  return parts.length > 0 ? parts.join(' · ') : DASH
}

const formatTps = (row: LiveRequestItem, isLive: boolean): string => {
  if (row.output_tps == null) return DASH
  const value = `${row.output_tps.toFixed(1)} tok/s`
  return isLive ? `≈ ${value}` : value
}

const formatType = (row: LiveRequestItem): string => {
  if (row.request_type === 'ws_v2') return 'ws'
  if (row.request_type === 'stream') return 'stream'
  if (row.request_type === 'sync') return 'sync'
  return row.stream ? 'stream' : 'sync'
}
</script>
