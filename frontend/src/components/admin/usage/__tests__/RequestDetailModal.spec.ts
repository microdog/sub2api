import { describe, expect, it, vi } from 'vitest'
import { mount, type VueWrapper } from '@vue/test-utils'
import { defineComponent } from 'vue'
import enDashboard from '@/i18n/locales/en/dashboard'
import RequestDetailModal from '../RequestDetailModal.vue'
import type { AdminUsageLog } from '@/types'

const BaseDialogStub = defineComponent({
  props: ['show', 'title'],
  emits: ['close'],
  template: '<div v-if="show" data-testid="dialog"><h3 data-testid="dialog-title">{{ title }}</h3><slot /></div>',
})

const resolveKey = (source: unknown, key: string): string => {
  const value = key.split('.').reduce<unknown>((acc, segment) => {
    if (acc && typeof acc === 'object' && segment in (acc as Record<string, unknown>)) {
      return (acc as Record<string, unknown>)[segment]
    }
    return undefined
  }, source)
  return typeof value === 'string' ? value : key
}

vi.mock('vue-i18n', async () => {
  const actual = await vi.importActual<typeof import('vue-i18n')>('vue-i18n')
  return {
    ...actual,
    useI18n: () => ({
      t: (key: string) => resolveKey(enDashboard, key),
    }),
  }
})

const baseRow: AdminUsageLog = {
  id: 1,
  user_id: 7,
  api_key_id: 3,
  account_id: 9,
  request_id: 'req_abc123',
  model: 'claude-sonnet-4-5',
  upstream_model: 'claude-sonnet-4-5-20250929',
  upstream_response_model: 'claude-sonnet-4-5-20250929',
  response_model: null,
  service_tier: 'priority',
  reasoning_effort: 'high',
  inbound_endpoint: '/v1/messages',
  upstream_endpoint: '/v1/messages',
  group_id: 2,
  subscription_id: null,
  input_tokens: 38,
  output_tokens: 500,
  cache_creation_tokens: 0,
  cache_read_tokens: 62,
  cache_creation_5m_tokens: 0,
  cache_creation_1h_tokens: 0,
  input_cost: 0.01,
  output_cost: 0.02,
  cache_creation_cost: 0,
  cache_read_cost: 0.005,
  total_cost: 0.035,
  actual_cost: 0.035,
  rate_multiplier: 1,
  long_context_billing_applied: false,
  billing_type: 0,
  request_type: 'stream',
  stream: true,
  native_compaction_v2: false,
  duration_ms: 2000,
  first_token_ms: 300,
  ttfb_ms: 250,
  first_text_ms: 420,
  first_reasoning_ms: 380,
  request_bytes: 1536,
  upstream_bytes: 2048,
  response_bytes: 4096,
  reasoning_tokens: 120,
  stop_reason: 'end_turn',
  session_id: 'sess_xyz',
  image_count: 0,
  image_size: null,
  image_input_size: null,
  image_output_size: null,
  image_size_source: null,
  image_size_breakdown: null,
  image_input_tokens: 0,
  image_input_cost: 0,
  image_output_tokens: 0,
  image_output_cost: 0,
  user_agent: 'claude-cli/2.0',
  ip_address: '203.0.113.5',
  cache_ttl_overridden: false,
  billing_mode: 'token',
  created_at: '2026-12-25T10:00:00Z',
  user: { id: 7, email: 'user@example.com' } as AdminUsageLog['user'],
  api_key: { id: 3, name: 'prod-key' } as AdminUsageLog['api_key'],
  group: { id: 2, name: 'default' } as AdminUsageLog['group'],
  upstream_request_id: 'up_req_999',
  model_mapping_chain: 'claude-sonnet-4-5→claude-sonnet-4-5-20250929',
  channel_id: 42,
  billing_tier: 'standard',
  account_rate_multiplier: 1.5,
  account_stats_cost: 0.0525,
}

const mountModal = (log: AdminUsageLog | null, showUser = true) => mount(RequestDetailModal, {
  props: { show: true, log, showUser },
  global: {
    stubs: {
      BaseDialog: BaseDialogStub,
      Icon: true,
    },
  },
})

const tileText = (wrapper: VueWrapper, key: string): string | undefined =>
  wrapper.find(`[data-testid="detail-tile-${key}"]`).exists()
    ? wrapper.get(`[data-testid="detail-tile-${key}"]`).text()
    : undefined

describe('RequestDetailModal', () => {
  it('renders telemetry, tokens, sizes, cost and request fields for a full admin row', () => {
    const wrapper = mountModal(baseRow, true)
    try {
      expect(wrapper.get('[data-testid="dialog-title"]').text()).toBe('Request Detail')
      // Header model chain and context
      expect(wrapper.text()).toContain('claude-sonnet-4-5')
      expect(wrapper.text()).toContain('claude-sonnet-4-5-20250929')
      expect(wrapper.text()).toContain('user@example.com')
      expect(wrapper.text()).toContain('prod-key')
      expect(wrapper.text()).toContain('default')

      // Timings
      expect(tileText(wrapper, 'ttfb')).toContain('250 ms')
      expect(tileText(wrapper, 'first_text')).toContain('420 ms')
      expect(tileText(wrapper, 'first_reasoning')).toContain('380 ms')
      expect(tileText(wrapper, 'duration')).toContain('2.00 s')
      expect(tileText(wrapper, 'output_tps')).toContain('250.0 tok/s')

      // Tokens
      expect(tileText(wrapper, 'reasoning_tokens')).toContain('120')
      expect(tileText(wrapper, 'cache_hit_rate')).toContain('62.0%')

      // Sizes
      expect(tileText(wrapper, 'request_bytes')).toContain('1.5 KB')
      expect(wrapper.get('[data-testid="detail-tile-request_bytes"] [title]').attributes('title')).toBe('1,536 bytes')
      expect(tileText(wrapper, 'upstream_bytes')).toContain('2 KB')
      expect(tileText(wrapper, 'response_bytes')).toContain('4 KB')

      // Cost
      expect(tileText(wrapper, 'rate_multiplier')).toContain('1.00x')
      expect(tileText(wrapper, 'billing_tier')).toContain('standard')
      expect(tileText(wrapper, 'service_tier')).toContain('Fast')
      expect(tileText(wrapper, 'account_rate_multiplier')).toContain('1.50x')
      expect(tileText(wrapper, 'account_stats_cost')).toContain('0.0525')

      // Request
      expect(tileText(wrapper, 'request_id')).toContain('req_abc123')
      expect(tileText(wrapper, 'upstream_request_id')).toContain('up_req_999')
      expect(tileText(wrapper, 'session_id')).toContain('sess_xyz')
      expect(tileText(wrapper, 'stop_reason')).toContain('end_turn')
      expect(tileText(wrapper, 'channel_id')).toContain('42')
      expect(tileText(wrapper, 'model_mapping_chain')).toContain('claude-sonnet-4-5→claude-sonnet-4-5-20250929')
      expect(tileText(wrapper, 'upstream_endpoint')).toContain('/v1/messages')
    } finally {
      wrapper.unmount()
    }
  })

  it('renders an em dash for missing telemetry timings and omits empty size fields', () => {
    const row: AdminUsageLog = {
      ...baseRow,
      ttfb_ms: null,
      first_text_ms: null,
      first_reasoning_ms: null,
      first_token_ms: null,
      duration_ms: null,
      reasoning_tokens: null,
      request_bytes: null,
      upstream_bytes: null,
      response_bytes: null,
      stop_reason: null,
    }
    const wrapper = mountModal(row, true)
    try {
      expect(tileText(wrapper, 'ttfb')).toContain('—')
      expect(tileText(wrapper, 'first_text')).toContain('—')
      expect(tileText(wrapper, 'first_reasoning')).toContain('—')
      expect(tileText(wrapper, 'first_token')).toContain('—')
      expect(tileText(wrapper, 'duration')).toContain('—')
      expect(tileText(wrapper, 'reasoning_tokens')).toBeUndefined()
      expect(wrapper.find('[data-testid="detail-section-sizes"]').exists()).toBe(false)
      expect(tileText(wrapper, 'stop_reason')).toBeUndefined()
    } finally {
      wrapper.unmount()
    }
  })

  it('hides admin-only fields when showUser is false', () => {
    const wrapper = mountModal({ ...baseRow, response_model: 'claude-sonnet-4-5' }, false)
    try {
      expect(wrapper.find('[data-testid="detail-user"]').exists()).toBe(false)
      expect(tileText(wrapper, 'upstream_request_id')).toBeUndefined()
      expect(tileText(wrapper, 'channel_id')).toBeUndefined()
      expect(tileText(wrapper, 'model_mapping_chain')).toBeUndefined()
      expect(tileText(wrapper, 'billing_tier')).toBeUndefined()
      expect(tileText(wrapper, 'account_rate_multiplier')).toBeUndefined()
      expect(tileText(wrapper, 'account_stats_cost')).toBeUndefined()
      expect(tileText(wrapper, 'upstream_endpoint')).toBeUndefined()
      // User view still shows its own response model in the header chain.
      expect(wrapper.text()).toContain('claude-sonnet-4-5')
    } finally {
      wrapper.unmount()
    }
  })
})
