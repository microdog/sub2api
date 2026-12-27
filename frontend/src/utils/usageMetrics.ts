import type { UsageLog } from '@/types'

type CacheHitRateInputs = Pick<UsageLog, 'input_tokens' | 'cache_read_tokens' | 'cache_creation_tokens'>

/**
 * Cache hit rate = cache_read_tokens / (input_tokens + cache_read_tokens + cache_creation_tokens).
 * Returns null when any input is missing or the denominator is 0.
 */
export function cacheHitRate(log: Partial<CacheHitRateInputs> | null | undefined): number | null {
  if (!log) return null
  const { input_tokens, cache_read_tokens, cache_creation_tokens } = log
  if (
    input_tokens == null ||
    cache_read_tokens == null ||
    cache_creation_tokens == null ||
    !Number.isFinite(input_tokens) ||
    !Number.isFinite(cache_read_tokens) ||
    !Number.isFinite(cache_creation_tokens)
  ) {
    return null
  }
  const total = input_tokens + cache_read_tokens + cache_creation_tokens
  if (total <= 0) return null
  const rate = cache_read_tokens / total
  return Number.isFinite(rate) ? rate : null
}

/** One-decimal percent display, or an em dash when the rate is unavailable. */
export function formatCacheHitRate(log: Partial<CacheHitRateInputs> | null | undefined): string {
  const rate = cacheHitRate(log)
  if (rate == null) return '—'
  return `${(rate * 100).toFixed(1)}%`
}
