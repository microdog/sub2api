import { describe, expect, it, vi } from 'vitest'
import { mount } from '@vue/test-utils'

import LiveUsageTable from '../LiveUsageTable.vue'
import type { LiveRequestItem } from '@/api/usage'

const messages: Record<string, string> = {
  'usage.livePanel.liveTitle': 'Live requests ({count})',
  'usage.livePanel.recentTitle': 'Recently finished',
  'usage.livePanel.noLive': 'No live requests',
  'usage.livePanel.noRecent': 'No recently finished requests',
  'usage.livePanel.loading': 'Loading...',
  'usage.livePanel.loadFailed': 'Failed to load live requests',
  'usage.livePanel.status': 'Status',
  'usage.livePanel.time': 'Time',
  'usage.livePanel.ttft': 'TTFT',
  'usage.livePanel.tps': 'tok/s',
  'usage.livePanel.live': 'Live',
  'usage.livePanel.done': 'Done',
  'usage.livePanel.failed': 'Failed',
  'usage.apiKeyFilter': 'API Key',
  'admin.usage.user': 'User',
  'admin.usage.account': 'Account',
  'admin.usage.group': 'Group',
  'usage.model': 'Model',
  'usage.reasoningEffort': 'Reasoning Effort',
  'usage.type': 'Type',
  'usage.tokens': 'Tokens',
  'usage.duration': 'Duration',
  'usage.ws': 'ws',
  'usage.stream': 'stream',
  'usage.sync': 'sync',
  'usage.unknown': 'unknown',
}

vi.mock('vue-i18n', async () => {
  const actual = await vi.importActual<typeof import('vue-i18n')>('vue-i18n')
  return {
    ...actual,
    useI18n: () => ({
      t: (key: string, params?: Record<string, unknown>) =>
        (messages[key] ?? key).replace(/\{(\w+)\}/g, (_, name: string) => String(params?.[name] ?? '')),
    }),
  }
})

const makeRow = (overrides: Partial<LiveRequestItem> = {}): LiveRequestItem => ({
  request_id: 'req-1',
  user_id: 7,
  user_name: 'alice',
  api_key_id: 3,
  api_key_name: 'main-key',
  group_id: 2,
  group_name: 'default',
  model: 'claude-sonnet-5-6',
  reasoning_effort: 'high',
  request_type: 'stream',
  stream: true,
  endpoint: '/v1/messages',
  started_at: '2026-12-25T00:00:00Z',
  duration_ms: 1500,
  first_token_ms: 850,
  input_tokens: 120,
  output_tokens: null,
  est_output_tokens: 45,
  output_tps: 30,
  failed: false,
  ...overrides,
})

const mountTable = (props: Record<string, unknown> = {}) =>
  mount(LiveUsageTable, {
    props: {
      live: [],
      recent: [],
      showUser: false,
      loading: false,
      error: false,
      ...props,
    },
  })

describe('LiveUsageTable', () => {
  it('renders live rows with formatted tokens, TTFT, duration and estimated tok/s', () => {
    const wrapper = mountTable({ live: [makeRow()] })
    const row = wrapper.get('[data-testid="live-row"]')

    expect(wrapper.text()).toContain('Live requests (1)')
    expect(row.get('[data-testid="cell-api-key"]').text()).toBe('main-key')
    expect(row.get('[data-testid="cell-group"]').text()).toBe('default')
    expect(row.get('[data-testid="cell-model"]').text()).toBe('claude-sonnet-5-6')
    expect(row.get('[data-testid="cell-effort"]').text()).toBe('High')
    expect(row.get('[data-testid="cell-type"]').text()).toBe('stream')
    expect(row.get('[data-testid="cell-tokens"]').text()).toBe('in 120 · ≈ 45 out')
    expect(row.get('[data-testid="cell-ttft"]').text()).toBe('850ms')
    expect(row.get('[data-testid="cell-duration"]').text()).toBe('1.5s')
    expect(row.get('[data-testid="cell-tps"]').text()).toBe('≈ 30.0 tok/s')
    expect(row.find('[data-testid="live-indicator"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="cell-user"]').exists()).toBe(false)
  })

  it('renders recent rows with exact output tokens, plain tok/s and failed badge', () => {
    const wrapper = mountTable({
      recent: [
        makeRow({
          request_id: 'req-2',
          output_tokens: 75,
          est_output_tokens: 60,
          output_tps: 12.34,
          failed: false,
        }),
        makeRow({
          request_id: 'req-3',
          request_type: 'ws_v2',
          stream: true,
          input_tokens: null,
          output_tokens: 10,
          est_output_tokens: 0,
          first_token_ms: null,
          output_tps: null,
          failed: true,
        }),
      ],
    })
    const rows = wrapper.findAll('[data-testid="recent-row"]')
    expect(rows).toHaveLength(2)

    expect(rows[0].get('[data-testid="cell-tokens"]').text()).toBe('in 120 · out 75')
    expect(rows[0].get('[data-testid="cell-tps"]').text()).toBe('12.3 tok/s')
    expect(rows[0].find('[data-testid="done-indicator"]').exists()).toBe(true)

    expect(rows[1].get('[data-testid="cell-type"]').text()).toBe('ws')
    expect(rows[1].get('[data-testid="cell-tokens"]').text()).toBe('out 10')
    expect(rows[1].get('[data-testid="cell-ttft"]').text()).toBe('—')
    expect(rows[1].get('[data-testid="cell-tps"]').text()).toBe('—')
    expect(rows[1].find('[data-testid="failed-badge"]').exists()).toBe(true)
  })

  it('formats token counts above 1000 with K units and one decimal', () => {
    const wrapper = mountTable({
      live: [makeRow({ input_tokens: 12345, est_output_tokens: 2345 })],
      recent: [
        makeRow({ request_id: 'req-2', input_tokens: 1001, output_tokens: 1500, est_output_tokens: 0 }),
      ],
    })
    expect(wrapper.get('[data-testid="live-row"] [data-testid="cell-tokens"]').text()).toBe(
      'in 12.3K · ≈ 2.3K out'
    )
    expect(wrapper.get('[data-testid="recent-row"] [data-testid="cell-tokens"]').text()).toBe(
      'in 1.0K · out 1.5K'
    )
  })

  it('renders the time part of started_at in the recent list only', () => {
    const startedAt = new Date(2026, 11, 25, 9, 8, 7).toISOString()
    const wrapper = mountTable({
      live: [makeRow()],
      recent: [makeRow({ request_id: 'req-2', started_at: startedAt })],
    })
    expect(wrapper.find('[data-testid="live-row"] [data-testid="cell-time"]').exists()).toBe(false)
    const timeCell = wrapper.get('[data-testid="recent-row"] [data-testid="cell-time"]')
    expect(timeCell.text()).toBe('09:08:07')
    expect(timeCell.text()).not.toContain('2026')
    expect(wrapper.get('[data-testid="recent-section"] thead').text()).toContain('Time')
  })

  it('formats empty reasoning effort like the usage history list', () => {
    const wrapper = mountTable({ live: [makeRow({ reasoning_effort: '' })] })
    expect(wrapper.get('[data-testid="live-row"] [data-testid="cell-effort"]').text()).toBe('-')
  })

  it('shows no type until the request type is known', () => {
    const wrapper = mountTable({ live: [makeRow({ request_type: '', stream: false })] })
    expect(wrapper.get('[data-testid="live-row"] [data-testid="cell-type"]').text()).toBe('—')
  })

  it('shows the user column only when showUser is true', () => {
    const wrapper = mountTable({ showUser: true, live: [makeRow()] })
    expect(wrapper.get('[data-testid="cell-user"]').text()).toBe('alice')
    expect(wrapper.text()).toContain('User')
  })

  it('shows the account in both lists only when showAccount is true', () => {
    const rows = {
      live: [makeRow(), makeRow({ request_id: 'req-2', account_id: 5, account_name: 'claude-max-1' })],
      recent: [makeRow({ account_id: 6, account_name: '' })],
    }
    const wrapper = mountTable({ ...rows, showAccount: true })
    expect(wrapper.findAll('[data-testid="cell-account"]').map((cell) => cell.text())).toEqual(['—', 'claude-max-1', '#6'])
    expect(wrapper.findAll('th').filter((th) => th.text() === 'Account')).toHaveLength(2)
    expect(mountTable(rows).find('[data-testid="cell-account"]').exists()).toBe(false)
  })

  it('caps the recent list at 10 rows and renders empty states', () => {
    const recent = Array.from({ length: 12 }, (_, i) =>
      makeRow({ request_id: `req-${i}`, output_tokens: i })
    )
    const wrapper = mountTable({ recent })
    expect(wrapper.findAll('[data-testid="recent-row"]')).toHaveLength(10)
    expect(wrapper.text()).toContain('No live requests')

    const empty = mountTable()
    expect(empty.text()).toContain('No live requests')
    expect(empty.text()).toContain('No recently finished requests')
  })

  it('shows first-load error and loading states', () => {
    const error = mountTable({ error: true })
    expect(error.find('[data-testid="live-error"]').text()).toBe('Failed to load live requests')
    expect(error.text()).toContain('No live requests')

    const loading = mountTable({ loading: true })
    expect(loading.text()).toContain('Loading...')
  })
})
