import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'

const apiGet = vi.fn()
const apiPost = vi.fn()
const operationsRefresh = {
  register: vi.fn(),
  unregister: vi.fn(),
  refresh: vi.fn().mockResolvedValue(undefined),
  isAvailable: { value: true },
  isLoading: { value: false },
}
vi.mock('~/composables/useApi', () => ({ useApi: () => ({ get: apiGet, post: apiPost, put: vi.fn(), patch: vi.fn(), del: vi.fn() }) }))
vi.mock('~/composables/usePolling', () => ({ usePolling: () => ({ pause: vi.fn(), resume: vi.fn() }) }))
vi.mock('~/composables/useOperationsRefresh', () => ({
  OPERATIONS_HEAVY_POLL_INTERVAL_MS: 30_000,
  useOperationsRefresh: () => operationsRefresh,
}))
vi.mock('quasar', () => ({ useQuasar: () => ({ notify: vi.fn() }) }))

const compact = {
  module: 'conn',
  series_id: 'synthetic/source/destination',
  series_display: null,
  state: 'BoundViolation',
  has_bounds: true,
  violation_count: 731,
  nobounds_count: 0,
  latest_event_ts: '2026-12-01T00:00:00Z',
  latest_event_type: 'BoundViolation',
  affected_features: ['packet_count'],
  last_trained_at: null,
  ok: false,
}
const page = { items: [compact], total: 731, limit: 50, offset: 0, has_more: true }
const summary = {
  total: 731,
  state_counts: { NoBounds: 0, BoundViolation: 731, OK: 0 },
  event_count: 900,
  nobounds_count: 0,
}
const group = {
  module: 'conn', state: 'BoundViolation', series_count: 731, event_count: 900,
  nobounds_count: 0, latest_event_ts: '2026-12-01T00:00:00Z',
}
const detail = {
  item: compact,
  available_features: ['packet_count'],
  current_bounds: { lower_bounds: { packet_count: 1 }, upper_bounds: { packet_count: 10 } },
  feature_event_counts: { packet_count: 900 },
}
const events = {
  items: [{ event_id: 'synthetic-event', ts: '2026-12-01T00:00:00Z', type: 'BoundViolation', features: ['packet_count'] }],
  total: 731,
  limit: 100,
  offset: 0,
  has_more: true,
  module: 'conn',
  series_id: compact.series_id,
}

function responseFor(url: string, params: Record<string, unknown> = {}) {
  if (url.endsWith('/configuration/runtime')) return { items: [] }
  if (url.endsWith('/bounds/page')) return { ...page, offset: Number(params.offset ?? 0), limit: Number(params.limit ?? page.limit), has_more: Number(params.offset ?? 0) + Number(params.limit ?? page.limit) < page.total }
  if (url.endsWith('/bounds/summary')) return summary
  if (url.endsWith('/bounds/groups')) return { items: [group], total: 1, limit: 9, offset: 0, has_more: false }
  if (url.endsWith('/bounds/detail')) return detail
  if (url.endsWith('/bounds/events')) return events
  if (url.endsWith('/readiness')) return { modules: [], live_poll_interval_seconds: 5 }
  if (url.endsWith('/artifacts')) return { items: [] }
  if (url.endsWith('/baselines')) return []
  if (url.endsWith('/label-sources')) return { items: [], invalid_file_count: 0, warning: null }
  if (url.endsWith('/retrain-boundaries/status')) return { state: 'idle', busy: false, error: null }
  if (url.endsWith('/timeseries/conn/data')) return { data: [] }
  return { data: [] }
}

async function mountBoundReview() {
  const { mountWithPlugins } = await import('../helpers/mount')
  const pageModule = await import('~/pages/operations/detection.vue')
  return mountWithPlugins(pageModule.default)
}

beforeEach(() => {
  setActivePinia(createPinia())
  apiGet.mockReset().mockImplementation(async (url: string, params?: Record<string, unknown>) => responseFor(url, params))
  apiPost.mockReset()
  operationsRefresh.register.mockReset()
  operationsRefresh.unregister.mockReset()
  operationsRefresh.refresh.mockReset().mockImplementation(async () => {
    const callback = operationsRefresh.register.mock.calls.at(-1)?.[0] as (() => Promise<void>) | undefined
    await callback?.()
  })
  vi.useFakeTimers()
})

afterEach(() => {
  vi.useRealTimers()
  vi.clearAllMocks()
})

describe('mounted bounded Bound Review consumer', () => {
  it('starts with page 50 and global summary reads, renders only the compact page, and performs no writes', async () => {
    const wrapper = await mountBoundReview()
    await flushPromises()
    const { useDetectionStore } = await import('~/stores/detectionStore')
    const store = useDetectionStore()
    expect(store.boundedReviewQuery.limit).toBe(50)
    expect(apiGet).toHaveBeenCalledWith('/api/v1/operations/bounds/page', expect.objectContaining({ limit: 50, offset: 0, states: ['NoBounds', 'BoundViolation'] }))
    expect(apiGet).toHaveBeenCalledWith('/api/v1/operations/bounds/summary', expect.any(Object))
    expect(wrapper.text()).toContain('731')
    expect(wrapper.text()).not.toContain('All rows')
    expect(apiGet.mock.calls.some(([url]) => String(url).endsWith('/bounds/detail') || String(url).endsWith('/bounds/events'))).toBe(false)
    expect(apiPost).not.toHaveBeenCalled()
    wrapper.unmount()
  })

  it('uses server pagination and canonical repeated states without requesting an All page size', async () => {
    const wrapper = await mountBoundReview()
    await flushPromises()
    const vm = wrapper.vm as unknown as { onBoundTableRequest: (request: unknown) => void }
    // A sort change resets the current page; page two is a separate unchanged-sort request.
    vm.onBoundTableRequest({ pagination: { page: 2, rowsPerPage: 50, sortBy: 'event_count', descending: true } })
    await flushPromises()
    const { useDetectionStore } = await import('~/stores/detectionStore')
    const store = useDetectionStore()
    expect(store.boundedReviewPage?.offset).toBe(0)
    expect(store.boundedReviewQuery.sort).toBe('event_count')
    expect(store.boundedReviewQuery.direction).toBe('desc')
    vm.onBoundTableRequest({ pagination: { page: 2, rowsPerPage: 50, sortBy: 'event_count', descending: true } })
    await flushPromises()
    expect(store.boundedReviewPage?.offset).toBe(50)
    expect(store.boundedReviewQuery.limit).toBe(50)
    expect(wrapper.find('[data-test="bound-review-table"]').exists()).toBe(true)
    expect(apiGet.mock.calls.some(([, params]) => params && (params as Record<string, unknown>).limit === 0)).toBe(false)
    wrapper.unmount()
  })

  it('does not locally truncate beyond one server page and preserves unknown summary counts', async () => {
    const wrapper = await mountBoundReview()
    await flushPromises()
    const { useDetectionStore } = await import('~/stores/detectionStore')
    const store = useDetectionStore()
    store.boundedReviewSummary = null
    store.boundedReviewSummaryLoading = false
    store.boundedReviewPage = {
      ...page,
      items: Array.from({ length: 50 }, (_, index) => ({ ...compact, series_id: `series-${index}` })),
      total: 731,
      has_more: true,
    }
    await flushPromises()
    expect(wrapper.findAll('[data-test="bound-review-table"] tbody tr')).toHaveLength(50)
    expect(wrapper.find('[data-test="global-summary-total"]').text()).toContain('Global summary unavailable')
    wrapper.unmount()
  })

  it('debounces search for 250ms and resets the current offset', async () => {
    const wrapper = await mountBoundReview()
    await flushPromises()
    const vm = wrapper.vm as unknown as { search: string }
    const { useDetectionStore } = await import('~/stores/detectionStore')
    const store = useDetectionStore()
    await store.setBoundedReviewQuery({ offset: 100 })
    const beforeSearch = store.boundedReviewQuery.q
    vm.search = 'source'
    await flushPromises()
    expect(store.boundedReviewQuery.offset).toBe(100)
    await vi.advanceTimersByTimeAsync(249)
    expect(store.boundedReviewQuery.q).toBe(beforeSearch)
    await vi.advanceTimersByTimeAsync(1)
    await flushPromises()
    expect(store.boundedReviewQuery.q).toBe('source')
    expect(store.boundedReviewQuery.offset).toBe(0)
    wrapper.unmount()
  })

  it('renders global counts independently and does not fetch children until a group is expanded', async () => {
    const wrapper = await mountBoundReview()
    await flushPromises()
    const vm = wrapper.vm as unknown as { boundReviewMode: 'flat' | 'groups'; toggleBoundGroup: (value: typeof group) => void }
    vm.boundReviewMode = 'groups'
    await flushPromises()
    expect(apiGet.mock.calls.filter(([url]) => String(url).endsWith('/bounds/page'))).toHaveLength(1)
    const { useDetectionStore } = await import('~/stores/detectionStore')
    const store = useDetectionStore()
    expect(store.boundedReviewGroups?.items).toHaveLength(1)
    expect(store.boundedReviewChildPage).toBeNull()
    vm.toggleBoundGroup(group)
    await flushPromises()
    expect(store.boundedReviewChildPage?.items).toHaveLength(1)
    expect(apiGet).toHaveBeenCalledWith('/api/v1/operations/bounds/page', expect.objectContaining({ module: 'conn', states: ['BoundViolation'], offset: 0 }))
    wrapper.unmount()
  })

  it('keeps empty state selection explicit and performs no page or group request', async () => {
    const wrapper = await mountBoundReview()
    await flushPromises()
    const { useDetectionStore } = await import('~/stores/detectionStore')
    const store = useDetectionStore()
    const existingSummary = store.boundedReviewSummary
    expect(existingSummary).toEqual(summary)
    apiGet.mockClear()
    await store.setBoundedReviewQuery({ states: [] })
    await flushPromises()
    expect(apiGet.mock.calls.filter(([url]) => String(url).endsWith('/bounds/page') || String(url).endsWith('/bounds/groups'))).toHaveLength(0)
    expect(apiGet.mock.calls.some(([url]) => String(url).endsWith('/bounds/summary'))).toBe(false)
    expect(store.boundedReviewSummary).toEqual(existingSummary)
    expect(wrapper.text()).toContain('No states selected')
    wrapper.unmount()
  })

  it('loads exact detail before the first 100 events and uses full-window feature counts', async () => {
    const wrapper = await mountBoundReview()
    await flushPromises()
    const vm = wrapper.vm as unknown as { openBound: (row: typeof compact) => void; selectedBound: Record<string, unknown> | null }
    vm.openBound(compact)
    await flushPromises()
    const detailIndex = apiGet.mock.calls.findIndex(([url]) => String(url).endsWith('/bounds/detail'))
    const eventsIndex = apiGet.mock.calls.findIndex(([url]) => String(url).endsWith('/bounds/events'))
    expect(detailIndex).toBeGreaterThan(-1)
    expect(eventsIndex).toBeGreaterThan(detailIndex)
    expect(apiGet.mock.calls[eventsIndex]?.[1]).toMatchObject({ limit: 100, offset: 0, module: 'conn', series_id: compact.series_id })
    expect(vm.selectedBound?.current_bounds).toEqual(detail.current_bounds)
    const { useDetectionStore } = await import('~/stores/detectionStore')
    const store = useDetectionStore()
    expect(store.boundedReviewFeatureEventCounts.packet_count).toBe(900)
    expect(apiPost).not.toHaveBeenCalled()
    wrapper.unmount()
  })

  it('does not display a no-event message while detail is pending or failed', async () => {
    const pendingDetail = new Promise<never>(() => undefined)
    apiGet.mockImplementation(async (url: string) => url.endsWith('/bounds/detail') ? pendingDetail : responseFor(url))
    const wrapper = await mountBoundReview()
    await flushPromises()
    const vm = wrapper.vm as unknown as { openBound: (row: typeof compact) => void }
    vm.openBound(compact)
    await flushPromises()
    expect(wrapper.find('[data-test="bound-no-events"]').exists()).toBe(false)
    expect(wrapper.find('[data-test="bound-detail-loading"]').exists()).toBe(true)
    wrapper.unmount()
  })

  it('keeps tuple selection when off-page, distinguishes module identity, and polls only bounded data', async () => {
    const wrapper = await mountBoundReview()
    await flushPromises()
    const vm = wrapper.vm as unknown as { openBound: (row: typeof compact) => void; selectedBoundedOffPage: boolean }
    vm.openBound(compact)
    await flushPromises()
    const { useDetectionStore } = await import('~/stores/detectionStore')
    const store = useDetectionStore()
    store.boundedReviewPage = { ...page, items: [], offset: 50 }
    await flushPromises()
    expect(store.boundedReviewSelection).toEqual({ module: 'conn', series_id: compact.series_id })
    expect(vm.selectedBoundedOffPage).toBe(true)
    store.selectBoundedReviewSeries({ module: 'mac_traffic', series_id: compact.series_id })
    expect(store.boundedReviewSelection).toEqual({ module: 'mac_traffic', series_id: compact.series_id })
    await operationsRefresh.register.mock.calls[0]?.[0]()
    expect(apiGet.mock.calls.some(([url]) => String(url).endsWith('/api/v1/operations/bounds'))).toBe(false)
    expect(apiPost).not.toHaveBeenCalled()
    wrapper.unmount()
  })
})
