import { describe, expect, it } from 'vitest'
import { cacheHitRate, formatCacheHitRate } from '../usageMetrics'

describe('cacheHitRate', () => {
  it('computes cache read share over input + cache read + cache creation', () => {
    expect(cacheHitRate({ input_tokens: 38, cache_read_tokens: 62, cache_creation_tokens: 0 })).toBeCloseTo(0.62)
    expect(formatCacheHitRate({ input_tokens: 38, cache_read_tokens: 62, cache_creation_tokens: 0 })).toBe('62.0%')
    expect(cacheHitRate({ input_tokens: 10, cache_read_tokens: 70, cache_creation_tokens: 20 })).toBeCloseTo(0.7)
    expect(formatCacheHitRate({ input_tokens: 10, cache_read_tokens: 70, cache_creation_tokens: 20 })).toBe('70.0%')
    expect(formatCacheHitRate({ input_tokens: 199, cache_read_tokens: 801, cache_creation_tokens: 0 })).toBe('80.1%')
  })

  it('returns null and an em dash when the denominator is zero or inputs are missing', () => {
    expect(cacheHitRate({ input_tokens: 0, cache_read_tokens: 0, cache_creation_tokens: 0 })).toBeNull()
    expect(cacheHitRate({ input_tokens: 0, cache_read_tokens: 0 })).toBeNull()
    expect(cacheHitRate({ input_tokens: null, cache_read_tokens: 10, cache_creation_tokens: 0 })).toBeNull()
    expect(cacheHitRate(null)).toBeNull()
    expect(formatCacheHitRate({ input_tokens: 0, cache_read_tokens: 0, cache_creation_tokens: 0 })).toBe('—')
  })
})
