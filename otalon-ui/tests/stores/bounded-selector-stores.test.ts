import { beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'

import { useConnectionsStore } from '~/stores/connectionsStore'
import { useMacSourcesStore } from '~/stores/macSourcesStore'
import { useProtoSourcesStore } from '~/stores/protoSourcesStore'
import type {
  SelectorAlarmPageResponse,
  SelectorDetailResponse,
  SelectorItem,
  SelectorPageResponse,
  SelectorSource,
} from '~/types/api'

/** Third `get` argument sent for every selector page read: abort signal, finite timeout, no retry. */
const PAGE_REQUEST_OPTIONS = { signal: expect.any(AbortSignal), timeout: 15_000, retry: 0 }

const get = vi.fn()
const post = vi.fn()
const put = vi.fn()
const patch = vi.fn()
const del = vi.fn()
vi.mock('~/composables/useApi', () => ({ useApi: () => ({ get, post, put, patch, del }) }))

const rootItem: SelectorItem = {
  module: 'conn',
  series_id: 'synthetic/source/destination',
  timeseries_id: 'synthetic/source/destination',
  series_display: null,
  display_label: 'synthetic source to destination',
  presence: 'live',
  profiled: true,
  has_frequency_profile: false,
  state: 'anomaly',
  is_wildcard: false,
  member_count: 1,
  collapsed_port_count: null,
  rule_trained: true,
  source_ip: '192.0.2.1',
  source_mac: null,
  destination_ip: '192.0.2.2',
  destination_mac: null,
  source_label: 'synthetic source',
  destination_label: 'synthetic destination',
  protocol: 'TCP',
  port: '502',
  name: null,
  ip: null,
}

const rootPage: SelectorPageResponse = {
  items: [rootItem],
  total: 731,
  limit: 50,
  offset: 0,
  has_more: true,
  source: 'conn',
  start: '2026-12-01T00:00:00Z',
  stop: '2026-12-02T00:00:00Z',
  silent_profiled_total: 7,
  work_scope: 'global_grouping_scan',
}

const rootAlarmPage: SelectorAlarmPageResponse = {
  items: [
    {
      group_id: '00000000-0000-4000-8000-000000000001',
      module: 'conn',
      start_timestamp: '2026-12-01T12:00:00Z',
      end_timestamp: null,
      primary_type: 'BoundViolation',
      matching_series_id: 'synthetic/source/destination',
      features: ['packet_count'],
      state: 'BoundViolation',
      rhythm_anomaly: false,
    },
  ],
  total: 151,
  limit: 100,
  offset: 0,
  has_more: true,
  badge: { features: ['packet_count'], state: 'BoundViolation' },
}

function deferred<T>() {
  let resolve!: (value: T) => void
  let reject!: (error: unknown) => void
  const promise = new Promise<T>((resolvePromise, rejectPromise) => {
    resolve = resolvePromise
    reject = rejectPromise
  })
  return { promise, resolve, reject }
}

function itemFor(source: SelectorSource): SelectorItem {
  if (source === 'conn') return rootItem
  return {
    ...rootItem,
    module: source,
    series_id: source === 'mac_traffic' ? 'AA:BB:CC:DD:EE:FF' : 'synthetic/protocol/hash',
    timeseries_id: source === 'mac_traffic' ? 'AA:BB:CC:DD:EE:FF' : 'synthetic/protocol/hash',
    display_label: source === 'mac_traffic' ? 'synthetic device' : 'synthetic protocol',
    member_count: 1,
    is_wildcard: false,
    rule_trained: false,
    source_ip: null,
    destination_ip: null,
    source_label: null,
    destination_label: null,
    protocol: source === 'proto_traffic' ? 'synthetic protocol' : null,
    port: null,
    name: source === 'mac_traffic' ? 'synthetic device' : null,
    ip: source === 'mac_traffic' ? '192.0.2.10' : null,
  }
}

function pageFor(source: SelectorSource, patch: Partial<SelectorPageResponse> = {}): SelectorPageResponse {
  return {
    ...rootPage,
    items: [itemFor(source)],
    source,
    ...patch,
  }
}

function detailFor(source: SelectorSource, seriesId?: string): SelectorDetailResponse {
  const item = itemFor(source)
  return { item: { ...item, ...(seriesId === undefined ? {} : { series_id: seriesId }) }, work_scope: 'global_metadata_scan' }
}

function alarmPageFor(patch: Partial<SelectorAlarmPageResponse> = {}): SelectorAlarmPageResponse {
  return { ...rootAlarmPage, ...patch }
}

function responseByRoute(url: string, params: Record<string, unknown> = {}): unknown {
  if (url.endsWith('/page')) {
    const source = params.source as SelectorSource
    return pageFor(source, { limit: Number(params.limit), offset: Number(params.offset) })
  }
  if (url.endsWith('/detail')) return detailFor(params.source as SelectorSource, String(params.series_id))
  if (url.endsWith('/alarm-page')) return alarmPageFor({ limit: Number(params.limit), offset: Number(params.offset) })
  throw new Error(`Unexpected GET route: ${url}`)
}

const sources = [
  { name: 'conn', create: () => useConnectionsStore() },
  { name: 'mac_traffic', create: () => useMacSourcesStore() },
  { name: 'proto_traffic', create: () => useProtoSourcesStore() },
] as const

describe('bounded selector source stores', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    get.mockReset()
    post.mockReset()
    put.mockReset()
    patch.mockReset()
    del.mockReset()
    get.mockImplementation((url: string, params: Record<string, unknown> = {}) =>
      Promise.resolve(responseByRoute(url, params)),
    )
  })

  it.each(sources)('$name consumes the dictionary producer page with a bounded default request', async ({
    name,
    create,
  }) => {
    const store = create()

    expect(store.selectorPage).toBeNull()
    expect(store.selectorSelectedSeriesId).toBeNull()
    await store.loadSelectorPage()

    expect(store.selectorQuery.source).toBe(name)
    expect(store.selectorPage).toEqual(pageFor(name))
    expect(store.selectorPage!.items.length).toBeLessThanOrEqual(50)
    expect(get).toHaveBeenCalledWith('/api/v1/timeseries/selectors/page', {
      source: name,
      start: '',
      stop: '',
      nonzero: false,
      fields: [],
      include_silent_profiled: false,
      sort: 'identity',
      direction: 'asc',
      limit: 50,
      offset: 0,
    }, { ...PAGE_REQUEST_OPTIONS, timeout: name === 'proto_traffic' ? 60_000 : 15_000 })
  })

  it('sends repeated filter/scope arrays, preserves explicit empty scope, and resets changed queries', async () => {
    const store = useConnectionsStore()
    await store.loadSelectorPage(100, 25)
    await store.setSelectorQuery({
      q: 'synthetic',
      fields: ['packet_count', 'byte_count'],
      alarm_group_id: '00000000-0000-4000-8000-000000000001',
      alarm_group_ids: [],
      state: 'anomaly',
      sort: 'source',
      direction: 'desc',
    })

    expect(store.selectorQuery.offset).toBe(0)
    expect(store.selectorQuery.alarm_group_ids).toEqual([])
    expect(get).toHaveBeenLastCalledWith('/api/v1/timeseries/selectors/page', {
      source: 'conn',
      start: '',
      stop: '',
      nonzero: false,
      fields: ['packet_count', 'byte_count'],
      q: 'synthetic',
      alarm_group_id: '00000000-0000-4000-8000-000000000001',
      alarm_group_ids: [''],
      include_silent_profiled: false,
      state: 'anomaly',
      sort: 'source',
      direction: 'desc',
      limit: 25,
      offset: 0,
    }, PAGE_REQUEST_OPTIONS)

    await store.setSelectorQuery({ alarm_group_ids: ['00000000-0000-4000-8000-000000000001'] })
    expect(get).toHaveBeenLastCalledWith(
      '/api/v1/timeseries/selectors/page',
      expect.objectContaining({ alarm_group_ids: ['00000000-0000-4000-8000-000000000001'] }),
      PAGE_REQUEST_OPTIONS,
    )
  })

  it('replaces pages, keeps global totals, caps limits, and resets an expired offset once', async () => {
    const store = useMacSourcesStore()
    const offsets: number[] = []
    get.mockImplementation((url: string, params: Record<string, unknown>) => {
      if (url.endsWith('/page')) {
        offsets.push(Number(params.offset))
        if (params.offset === 75) return Promise.resolve(pageFor('mac_traffic', { items: [], offset: 75, total: 50, has_more: false }))
        if (params.offset === 0 && offsets.length > 1) return Promise.resolve(pageFor('mac_traffic', { offset: 0, total: 50 }))
      }
      return Promise.resolve(responseByRoute(url, params))
    })

    await store.loadSelectorPage(0, 999)
    expect(store.selectorPage!.limit).toBe(250)
    await store.loadSelectorPage(75, 25)

    expect(offsets).toEqual([0, 75, 0])
    expect(store.selectorQuery.offset).toBe(0)
    expect(store.selectorPage).toEqual(pageFor('mac_traffic', { offset: 0, total: 50 }))
    expect(store.selectorPage!.total).toBe(50)
  })

  it('replaces a normal next page instead of accumulating rows from page one', async () => {
    const store = useConnectionsStore()
    const nextItem = { ...rootItem, series_id: 'synthetic/second/page', timeseries_id: 'synthetic/second/page' }
    await store.loadSelectorPage(0, 50)
    get.mockResolvedValueOnce(pageFor('conn', { items: [nextItem], offset: 50, total: 731 }))

    await store.loadSelectorPage(50)

    expect(store.selectorPage?.items).toEqual([nextItem])
    expect(store.selectorPage?.items).not.toContain(rootItem)
    expect(store.selectorPage?.total).toBe(731)
  })

  it('retains the last valid page after same-query errors and recovers without inventing empty success', async () => {
    const store = useProtoSourcesStore()
    const valid = pageFor('proto_traffic')
    get.mockResolvedValueOnce(valid)
    await store.loadSelectorPage()
    get.mockRejectedValueOnce(new Error('temporary selector failure'))

    await store.refreshSelectorPage()
    expect(store.selectorPage).toEqual(valid)
    expect(store.selectorPageError).toBe('temporary selector failure')
    expect(store.selectorPageLoading).toBe(false)

    const knownEmpty = pageFor('proto_traffic', { items: [], total: 0, has_more: false })
    get.mockResolvedValueOnce(knownEmpty)
    await store.refreshSelectorPage()
    expect(store.selectorPage).toEqual(knownEmpty)
    expect(store.selectorPageError).toBeNull()
  })

  it('preserves page offset and exact selection on refresh, while query changes do not clear selection', async () => {
    const store = useConnectionsStore()
    await store.loadSelectorPage(50, 50)
    store.selectSelectorSeries('off/page/exact/id')
    await store.refreshSelectorPage()

    expect(get).toHaveBeenLastCalledWith(
      '/api/v1/timeseries/selectors/page',
      expect.objectContaining({ offset: 50, limit: 50 }),
      PAGE_REQUEST_OPTIONS,
    )
    await store.setSelectorQuery({ q: 'not-current-page' })
    expect(store.selectorQuery.offset).toBe(0)
    expect(store.selectorSelectedSeriesId).toBe('off/page/exact/id')
  })

  it('rejects stale page success and stale failure/finally from superseded queries', async () => {
    const store = useConnectionsStore()
    const stale = deferred<SelectorPageResponse>()
    get.mockReturnValueOnce(stale.promise)
    const oldRead = store.loadSelectorPage()
    const fresh = pageFor('conn', { items: [], total: 0, has_more: false })
    get.mockResolvedValueOnce(fresh)
    await store.setSelectorQuery({ q: 'new query' })
    stale.resolve(rootPage)
    await oldRead
    expect(store.selectorPage).toEqual(fresh)
    expect(store.selectorPageLoading).toBe(false)

    const staleFailure = deferred<SelectorPageResponse>()
    get.mockReturnValueOnce(staleFailure.promise)
    const failedLateRead = store.loadSelectorPage()
    get.mockResolvedValueOnce(pageFor('conn', { total: 19 }))
    await store.setSelectorQuery({ q: 'newer query' })
    staleFailure.reject(new Error('late stale page failure'))
    await failedLateRead
    expect(store.selectorPage!.total).toBe(19)
    expect(store.selectorPageError).toBeNull()
    expect(store.selectorPageLoading).toBe(false)
  })

  it('keeps exact selection off-page, does not auto-select, and performs detail only when explicitly requested', async () => {
    const store = useConnectionsStore()
    await store.loadSelectorPage()
    expect(store.selectorSelectedSeriesId).toBeNull()
    store.selectSelectorSeries('exact/slash/id')
    expect(store.selectorSelectedSeriesId).toBe('exact/slash/id')
    expect(get).toHaveBeenCalledTimes(1)

    get.mockResolvedValueOnce(detailFor('conn', 'exact/slash/id'))
    get.mockResolvedValueOnce(rootAlarmPage)
    await store.loadSelectorDetail()
    expect(get).toHaveBeenNthCalledWith(2, '/api/v1/timeseries/selectors/detail', {
      source: 'conn',
      series_id: 'exact/slash/id',
      start: '',
      stop: '',
    })
    expect(store.selectorDetail?.item.series_id).toBe('exact/slash/id')
    expect(get.mock.calls.map(([url]) => url)).toEqual([
      '/api/v1/timeseries/selectors/page',
      '/api/v1/timeseries/selectors/detail',
      '/api/v1/timeseries/selectors/alarm-page',
    ])
  })

  it('keeps the selected ID on detail 404, retains prior detail, and does not request alarm evidence', async () => {
    const store = useMacSourcesStore()
    store.selectSelectorSeries('exact/unknown/id')
    get.mockRejectedValueOnce({ status: 404, message: 'Selector key not found' })

    await store.loadSelectorDetail()

    expect(store.selectorSelectedSeriesId).toBe('exact/unknown/id')
    expect(store.selectorDetail).toBeNull()
    expect(store.selectorDetailError).toBe('Selector key not found')
    expect(store.selectorAlarmPage).toBeNull()
    expect(get.mock.calls.map(([url]) => url)).toEqual(['/api/v1/timeseries/selectors/detail'])
  })

  it('loads selected evidence only after exact detail and preserves the full aggregate badge while paging', async () => {
    const store = useProtoSourcesStore()
    store.selectSelectorSeries('synthetic/protocol/hash')
    const alarmNext = alarmPageFor({
      items: [],
      offset: 100,
      limit: 100,
      badge: { features: ['packet_count', 'byte_count'], state: 'NoBounds' },
    })
    get.mockResolvedValueOnce(detailFor('proto_traffic', 'synthetic/protocol/hash'))
    get.mockResolvedValueOnce(rootAlarmPage)
    get.mockResolvedValueOnce(alarmNext)

    await store.loadSelectorDetail()
    expect(get.mock.calls.map(([url]) => url)).toEqual([
      '/api/v1/timeseries/selectors/detail',
      '/api/v1/timeseries/selectors/alarm-page',
    ])
    expect(get.mock.calls[1]![1]).toEqual({
      source: 'proto_traffic',
      series_id: 'synthetic/protocol/hash',
      start: '',
      stop: '',
      limit: 100,
      offset: 0,
    })
    expect(store.selectorAlarmPage?.badge).toEqual({ features: ['packet_count'], state: 'BoundViolation' })

    await store.loadSelectorAlarmPage(100, 600)
    expect(get).toHaveBeenLastCalledWith(
      '/api/v1/timeseries/selectors/alarm-page',
      expect.objectContaining({ limit: 500, offset: 100 }),
    )
    expect(store.selectorAlarmPage).toEqual(alarmNext)
    expect(store.selectorAlarmPage!.badge.features).toHaveLength(2)
  })

  it('invalidates evidence on loaded-group scope changes and window changes while retaining exact ID', async () => {
    const store = useConnectionsStore()
    store.selectSelectorSeries('same/exact/id')
    get.mockResolvedValueOnce(detailFor('conn', 'same/exact/id'))
    get.mockResolvedValueOnce(rootAlarmPage)
    await store.loadSelectorDetail()

    get.mockResolvedValueOnce(pageFor('conn'))
    await store.setSelectorQuery({ alarm_group_ids: ['00000000-0000-4000-8000-000000000001'] })
    expect(store.selectorSelectedSeriesId).toBe('same/exact/id')
    expect(store.selectorDetail).not.toBeNull()
    expect(store.selectorAlarmPage).toBeNull()
    await store.loadSelectorPage(50)
    expect(store.selectorDetail).not.toBeNull()
    await store.setSelectorQuery({ alarm_group_ids: [] })
    await store.loadSelectorAlarmPage()
    expect(store.selectorQuery.alarm_group_ids).toEqual([])
    expect(get).toHaveBeenLastCalledWith(
      '/api/v1/timeseries/selectors/alarm-page',
      expect.objectContaining({
        series_id: 'same/exact/id',
        alarm_group_ids: [''],
      }),
    )

    get.mockResolvedValueOnce(pageFor('conn'))
    await store.setSelectorQuery({ alarm_group_ids: ['00000000-0000-4000-8000-000000000001'] })
    await store.loadSelectorAlarmPage()
    expect(get).toHaveBeenLastCalledWith(
      '/api/v1/timeseries/selectors/alarm-page',
      expect.objectContaining({ alarm_group_ids: ['00000000-0000-4000-8000-000000000001'] }),
    )

    get.mockResolvedValueOnce(pageFor('conn'))
    await store.setSelectorQuery({ start: '2026-12-01T00:00:00Z' })
    expect(store.selectorSelectedSeriesId).toBe('same/exact/id')
    expect(store.selectorDetail).toBeNull()
    expect(store.selectorAlarmPage).toBeNull()
    expect(store.selectorDetailLoading).toBe(false)
    expect(store.selectorAlarmPageLoading).toBe(false)
  })

  it('ignores a late successful detail for an ID that is no longer selected', async () => {
    const store = useProtoSourcesStore()
    const oldDetail = deferred<SelectorDetailResponse>()
    store.selectSelectorSeries('old/protocol/hash')
    get.mockReturnValueOnce(oldDetail.promise)
    const oldRead = store.loadSelectorDetail()
    store.selectSelectorSeries('new/protocol/hash')
    oldDetail.resolve(detailFor('proto_traffic', 'old/protocol/hash'))

    await oldRead

    expect(store.selectorSelectedSeriesId).toBe('new/protocol/hash')
    expect(store.selectorDetail).toBeNull()
    expect(store.selectorAlarmPage).toBeNull()
    expect(get.mock.calls.map(([url]) => url)).toEqual(['/api/v1/timeseries/selectors/detail'])
  })

  it('ignores stale selection detail errors and stale alarm success after selection changes', async () => {
    const store = useMacSourcesStore()
    const staleDetail = deferred<SelectorDetailResponse>()
    store.selectSelectorSeries('old/exact/id')
    get.mockReturnValueOnce(staleDetail.promise)
    const oldDetailRead = store.loadSelectorDetail()
    store.selectSelectorSeries('new/exact/id')
    staleDetail.reject(new Error('stale selected detail'))
    await oldDetailRead
    expect(store.selectorSelectedSeriesId).toBe('new/exact/id')
    expect(store.selectorDetailError).toBeNull()
    expect(store.selectorDetailLoading).toBe(false)

    get.mockResolvedValueOnce(detailFor('mac_traffic', 'new/exact/id'))
    const staleAlarm = deferred<SelectorAlarmPageResponse>()
    get.mockReturnValueOnce(staleAlarm.promise)
    const loadingDetail = store.loadSelectorDetail()
    await Promise.resolve()
    store.selectSelectorSeries('latest/exact/id')
    staleAlarm.resolve(rootAlarmPage)
    await loadingDetail
    expect(store.selectorSelectedSeriesId).toBe('latest/exact/id')
    expect(store.selectorAlarmPage).toBeNull()
    expect(store.selectorAlarmPageLoading).toBe(false)
  })

  it('ignores late detail and alarm errors after the selected time window changes', async () => {
    const store = useConnectionsStore()
    store.selectSelectorSeries('same/exact/id')
    const staleDetail = deferred<SelectorDetailResponse>()
    get.mockReturnValueOnce(staleDetail.promise)
    const detailRead = store.loadSelectorDetail()
    get.mockImplementation((url: string, params: Record<string, unknown>) =>
      Promise.resolve(responseByRoute(url, params)),
    )
    await store.setSelectorQuery({ start: '2026-12-01T00:00:00Z' })
    staleDetail.reject(new Error('late detail failure'))
    await detailRead
    expect(store.selectorSelectedSeriesId).toBe('same/exact/id')
    expect(store.selectorDetailError).toBeNull()
    expect(store.selectorDetailLoading).toBe(false)

    const alarmStarted = deferred<undefined>()
    const staleAlarm = deferred<SelectorAlarmPageResponse>()
    get.mockImplementation((url: string, params: Record<string, unknown>) => {
      if (url.endsWith('/alarm-page')) {
        alarmStarted.resolve(undefined)
        return staleAlarm.promise
      }
      return Promise.resolve(responseByRoute(url, params))
    })
    const selectedDetailRead = store.loadSelectorDetail()
    await alarmStarted.promise
    get.mockImplementation((url: string, params: Record<string, unknown>) =>
      Promise.resolve(responseByRoute(url, params)),
    )
    await store.setSelectorQuery({ stop: '2026-12-03T00:00:00Z' })
    staleAlarm.reject(new Error('late alarm failure'))
    await selectedDetailRead
    expect(store.selectorSelectedSeriesId).toBe('same/exact/id')
    expect(store.selectorDetail).toBeNull()
    expect(store.selectorAlarmPage).toBeNull()
    expect(store.selectorAlarmPageError).toBeNull()
    expect(store.selectorAlarmPageLoading).toBe(false)
  })

  it('keeps equal IDs in different source stores independent and uses GET-only selector routes', async () => {
    const connections = useConnectionsStore()
    const macs = useMacSourcesStore()
    const protos = useProtoSourcesStore()
    connections.selectSelectorSeries('shared/exact/id')
    macs.selectSelectorSeries('shared/exact/id')
    protos.selectSelectorSeries('shared/exact/id')
    expect(connections.selectorQuery.source).toBe('conn')
    expect(macs.selectorQuery.source).toBe('mac_traffic')
    expect(protos.selectorQuery.source).toBe('proto_traffic')

    for (const store of [connections, macs, protos]) {
      await store.loadSelectorPage()
      await store.loadSelectorDetail()
    }

    expect(get.mock.calls.every(([url]) => url.startsWith('/api/v1/timeseries/selectors/'))).toBe(true)
    expect(post).not.toHaveBeenCalled()
    expect(put).not.toHaveBeenCalled()
    expect(patch).not.toHaveBeenCalled()
    expect(del).not.toHaveBeenCalled()
    expect(get.mock.calls.some(([url]) => String(url).includes('/frequency/'))).toBe(false)
    expect(get.mock.calls.some(([url]) => String(url).includes('/anomalies/'))).toBe(false)
    expect(get.mock.calls.some(([url]) => String(url).endsWith('/ids'))).toBe(false)
    expect(get.mock.calls.some(([url]) => String(url).includes('/inventory'))).toBe(false)
  })
})
