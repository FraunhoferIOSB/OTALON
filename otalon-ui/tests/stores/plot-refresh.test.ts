import { beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { flushPromises, mount } from '@vue/test-utils'

import FeaturePlot from '~/components/connection/FeaturePlot.vue'
import { useConnectionsStore } from '~/stores/connectionsStore'
import { invalidateMacTimeseriesRequests, useMacTimeseriesStore } from '~/stores/macTimeseriesStore'
import { invalidateProtoTimeseriesRequests, useProtoTimeseriesStore } from '~/stores/protoTimeseriesStore'
import { invalidateTimeseriesRequests, useTimeseriesStore } from '~/stores/timeseriesStore'
import {
  isSelectorDetailCurrent,
  loadSelectorDetail,
  refreshSelectorWindow,
} from '~/utils/selector-page-state'
import type {
  SelectorAlarmPageResponse,
  SelectorDetailResponse,
  SelectorItem,
  SelectorPageResponse,
} from '~/types/api'

const echartsMock = vi.hoisted(() => {
  const instance = {
    setOption: vi.fn(),
    dispose: vi.fn(),
    resize: vi.fn(),
    getDom: vi.fn<() => HTMLElement>(),
  }
  return {
    instance,
    init: vi.fn((host: HTMLElement) => {
      instance.getDom.mockReturnValue(host)
      return instance
    }),
  }
})

vi.mock('echarts', () => ({ init: echartsMock.init }))
vi.mock('quasar', async (importOriginal) => ({
  ...(await importOriginal<typeof import('quasar')>()),
  useQuasar: () => ({ dark: { isActive: false } }),
}))
vi.mock('@vueuse/core', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@vueuse/core')>()),
  useResizeObserver: vi.fn(),
}))

const get = vi.fn()
vi.mock('~/composables/useApi', () => ({
  useApi: () => ({ get, post: vi.fn(), put: vi.fn(), patch: vi.fn(), del: vi.fn() }),
}))

const fetchMock = vi.fn()

function deferred<T>() {
  let resolve!: (value: T) => void
  let reject!: (error: unknown) => void
  const promise = new Promise<T>((res, rej) => {
    resolve = res
    reject = rej
  })
  return { promise, resolve, reject }
}

const baseItem: SelectorItem = {
  module: 'conn',
  series_id: 'A',
  timeseries_id: 'A',
  series_display: null,
  display_label: 'synthetic',
  presence: 'live',
  profiled: true,
  has_frequency_profile: false,
  state: 'normal',
  is_wildcard: false,
  member_count: 1,
  collapsed_port_count: null,
  rule_trained: true,
  source_ip: '192.0.2.1',
  source_mac: null,
  destination_ip: '192.0.2.2',
  destination_mac: null,
  source_label: null,
  destination_label: null,
  protocol: 'TCP',
  port: '502',
  name: null,
  ip: null,
}

function detailFor(seriesId: string): SelectorDetailResponse {
  return { item: { ...baseItem, series_id: seriesId, timeseries_id: seriesId }, work_scope: 'global_metadata_scan' }
}

function alarmPage(): SelectorAlarmPageResponse {
  return {
    items: [],
    total: 0,
    limit: 100,
    offset: 0,
    has_more: false,
    badge: { features: [], state: 'Normal' },
  } as unknown as SelectorAlarmPageResponse
}

function pagePayload(): SelectorPageResponse {
  return {
    items: [baseItem],
    total: 1,
    limit: 50,
    offset: 0,
    has_more: false,
    source: 'conn',
    start: '',
    stop: '',
    silent_profiled_total: 0,
    work_scope: 'global_grouping_scan',
  } as unknown as SelectorPageResponse
}

const T0 = { start: '2026-12-01T00:00:00.000Z', stop: '2026-12-03T12:00:00.000Z' }
const T1 = { start: '2026-12-01T00:01:00.000Z', stop: '2026-12-03T12:01:00.000Z' }

function boundsResponse(value: number) {
  return {
    data: [{ time: '2026-12-01T00:00:00Z', value, lower_bound: null, upper_bound: null }],
    row_count: 1,
    parameters: { bucket_seconds: 60 },
  }
}

/** Route selector GETs through per-route handlers; unlisted routes answer with benign payloads. */
function routeSelectorGets(handlers: {
  detail?: (params: Record<string, unknown>) => Promise<unknown>
  alarm?: (params: Record<string, unknown>) => Promise<unknown>
} = {}) {
  get.mockImplementation((url: string, params: Record<string, unknown> = {}) => {
    if (url.endsWith('/detail')) {
      return handlers.detail?.(params) ?? Promise.resolve(detailFor(String(params.series_id)))
    }
    if (url.endsWith('/alarm-page')) return handlers.alarm?.(params) ?? Promise.resolve(alarmPage())
    if (url.endsWith('/page')) return Promise.resolve(pagePayload())
    throw new Error(`Unexpected GET route: ${url}`)
  })
}

beforeEach(() => {
  setActivePinia(createPinia())
  get.mockReset()
  fetchMock.mockReset()
  vi.stubGlobal('$fetch', fetchMock)
})

describe('selected metrics start after exact detail, independent of the scoped alarm page', () => {
  it('resolves detail, marks it current and lets metrics start while the alarm page is still pending', async () => {
    const store = useConnectionsStore()
    const timeseries = useTimeseriesStore()
    const alarm = deferred<SelectorAlarmPageResponse>()
    routeSelectorGets({ alarm: () => alarm.promise })
    store.selectSelectorSeries('A')
    store.selectorQuery.start = T0.start
    store.selectorQuery.stop = T0.stop
    fetchMock.mockResolvedValue(boundsResponse(1))

    await loadSelectorDetail(store, { awaitAlarmPage: false })

    // Detail is applied and current although the alarm request has not completed.
    expect(store.selectorDetail?.item.series_id).toBe('A')
    expect(isSelectorDetailCurrent(store)).toBe(true)
    expect(store.selectorAlarmPageLoading).toBe(true)
    expect(store.selectorAlarmPage).toBeNull()

    // The metric request is not gated on the alarm page.
    await timeseries.fetchPlotData('A', ['packet_count'], T0.start, T0.stop)
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/anomalies/bounds',
      expect.objectContaining({ params: expect.objectContaining({ uci: 'A', start: T0.start, stop: T0.stop }) }),
    )
    expect(timeseries.plotData.packet_count).toHaveLength(1)
    expect(store.selectorAlarmPage).toBeNull()

    alarm.resolve(alarmPage())
    await vi.waitFor(() => expect(store.selectorAlarmPageLoading).toBe(false))
    expect(store.selectorAlarmPage).toEqual(alarmPage())
  })

  it('still waits for the alarm page by default so existing callers keep their contract', async () => {
    const store = useConnectionsStore()
    const alarm = deferred<SelectorAlarmPageResponse>()
    routeSelectorGets({ alarm: () => alarm.promise })
    store.selectSelectorSeries('A')
    let settled = false
    const read = loadSelectorDetail(store).then(() => {
      settled = true
    })
    await vi.waitFor(() => expect(store.selectorAlarmPageLoading).toBe(true))
    expect(settled).toBe(false)
    alarm.resolve(alarmPage())
    await read
    expect(settled).toBe(true)
  })

  it('does not treat detail as current when its error is set or the identity differs', async () => {
    const store = useConnectionsStore()
    routeSelectorGets({ detail: () => Promise.reject(new Error('detail failed')) })
    store.selectSelectorSeries('A')
    await loadSelectorDetail(store, { awaitAlarmPage: false })

    expect(store.selectorDetailError).toBe('detail failed')
    expect(isSelectorDetailCurrent(store)).toBe(false)
    expect(store.selectorAlarmPage).toBeNull()
    expect(get.mock.calls.map(([url]) => url)).toEqual(['/api/v1/timeseries/selectors/detail'])
  })
})

describe('selection races A->B and A->B->A', () => {
  it('drops A completions after B and after A->B->A, applying only the newest read', async () => {
    const store = useConnectionsStore()
    const firstA = deferred<SelectorDetailResponse>()
    const secondA = deferred<SelectorDetailResponse>()
    const detailB = deferred<SelectorDetailResponse>()
    const queue = [firstA, detailB, secondA]
    routeSelectorGets({ detail: () => queue.shift()!.promise })

    store.selectSelectorSeries('A')
    const readA1 = loadSelectorDetail(store, { awaitAlarmPage: false })
    store.selectSelectorSeries('B')
    const readB = loadSelectorDetail(store, { awaitAlarmPage: false })
    store.selectSelectorSeries('A')
    const readA2 = loadSelectorDetail(store, { awaitAlarmPage: false })

    // Old A completes first; it is the same identity as the current selection but a stale read.
    firstA.resolve(detailFor('A'))
    await readA1
    expect(store.selectorDetail).toBeNull()
    expect(isSelectorDetailCurrent(store)).toBe(false)

    detailB.resolve(detailFor('B'))
    await readB
    expect(store.selectorDetail).toBeNull()
    expect(store.selectorSelectedSeriesId).toBe('A')

    secondA.resolve(detailFor('A'))
    await readA2
    expect(store.selectorDetail?.item.series_id).toBe('A')
    expect(isSelectorDetailCurrent(store)).toBe(true)
  })

  it('ignores a stale alarm page and stale detail error after the selection moved away', async () => {
    const store = useConnectionsStore()
    const staleAlarm = deferred<SelectorAlarmPageResponse>()
    routeSelectorGets({ alarm: () => staleAlarm.promise })
    store.selectSelectorSeries('A')
    await loadSelectorDetail(store, { awaitAlarmPage: false })
    store.selectSelectorSeries('B')
    staleAlarm.resolve({ ...alarmPage(), total: 99 })
    await Promise.resolve()

    expect(store.selectorAlarmPage).toBeNull()
    expect(store.selectorAlarmPageError).toBeNull()
    expect(store.selectorAlarmPageLoading).toBe(false)
    expect(isSelectorDetailCurrent(store)).toBe(false)
  })

  it('invalidates in-flight plot requests so an older identity cannot overwrite newer data', async () => {
    const timeseries = useTimeseriesStore()
    const slowA = deferred<ReturnType<typeof boundsResponse>>()
    fetchMock.mockImplementation((_url: string, options: { params: { uci: string } }) =>
      options.params.uci === 'A' ? slowA.promise : Promise.resolve(boundsResponse(2)),
    )

    const readA = timeseries.fetchPlotData('A', ['packet_count'], T0.start, T0.stop)
    invalidateTimeseriesRequests()
    await timeseries.fetchPlotData('B', ['packet_count'], T0.start, T0.stop)
    slowA.resolve(boundsResponse(1))
    await readA

    expect(timeseries.plotData.packet_count![0]!.value).toBe(2)
  })

  it('keeps isLoading true until the newest load finishes, even if an older load settles later', async () => {
    const timeseries = useTimeseriesStore()
    const older = deferred<ReturnType<typeof boundsResponse>>()
    const newer = deferred<ReturnType<typeof boundsResponse>>()
    timeseries.availableFeatures = ['packet_count']
    const bodies = [older, newer]
    fetchMock.mockImplementation((url: string) =>
      url.endsWith('/bounds') ? bodies.shift()!.promise : Promise.resolve({ data: [] }),
    )

    const first = timeseries.fetchAllForUci('A', T0.start, T0.stop)
    const second = timeseries.fetchAllForUci('B', T0.start, T0.stop)
    older.resolve(boundsResponse(1))
    await first
    expect(timeseries.isLoading).toBe(true)

    newer.resolve(boundsResponse(2))
    await second
    expect(timeseries.isLoading).toBe(false)
    expect(timeseries.plotData.packet_count![0]!.value).toBe(2)
  })
})

describe('rolling window refresh keeps selection and data stable', () => {
  it('retains selection and previous plots, and ignores a detail read from the previous window', async () => {
    const store = useConnectionsStore()
    const timeseries = useTimeseriesStore()
    const oldWindowDetail = deferred<SelectorDetailResponse>()
    routeSelectorGets()
    store.selectSelectorSeries('A')
    store.selectorQuery.start = T0.start
    store.selectorQuery.stop = T0.stop
    await loadSelectorDetail(store, { awaitAlarmPage: false })
    timeseries.plotData = { packet_count: boundsResponse(7).data as never }

    // A detail read for the old window is still in flight when the window rolls forward.
    routeSelectorGets({ detail: () => oldWindowDetail.promise })
    const staleRead = loadSelectorDetail(store, { awaitAlarmPage: false })
    routeSelectorGets()
    await refreshSelectorWindow(store, T1.start, T1.stop)
    oldWindowDetail.resolve(detailFor('A'))
    await staleRead

    expect(store.selectorSelectedSeriesId).toBe('A')
    expect(store.selectorQuery.start).toBe(T1.start)
    expect(store.selectorQuery.stop).toBe(T1.stop)
    // Previously applied detail belongs to the old window, so it is no longer "current" ...
    expect(isSelectorDetailCurrent(store)).toBe(false)
    // ... but the plotted data was not wiped by the rolling refresh itself.
    expect(timeseries.plotData.packet_count).toHaveLength(1)
  })

  it('does not roll a non-equivalent window (different duration) through the rolling path', async () => {
    const store = useConnectionsStore()
    routeSelectorGets()
    store.selectorQuery.start = T0.start
    store.selectorQuery.stop = T0.stop

    await refreshSelectorWindow(store, T1.start, '2026-12-04T00:00:00.000Z')

    expect(store.selectorQuery.start).toBe(T0.start)
    expect(store.selectorQuery.stop).toBe(T0.stop)
    expect(get).not.toHaveBeenCalled()
  })
})

describe('same-identity error preservation lives in the store', () => {
  it('preserves previous series for a failed feature on the same identity and reports the error', async () => {
    const timeseries = useTimeseriesStore()
    timeseries.plotData = {
      packet_count: boundsResponse(1).data as never,
      total_volume: boundsResponse(5).data as never,
    }
    // Establish identity A for the applied data.
    fetchMock.mockResolvedValue(boundsResponse(1))
    await timeseries.fetchPlotData('A', ['packet_count', 'total_volume'], T0.start, T0.stop)

    fetchMock.mockImplementation((_url: string, options: { params: { metric: string } }) =>
      options.params.metric === 'total_volume'
        ? Promise.reject(new Error('volume unavailable'))
        : Promise.resolve(boundsResponse(9)),
    )
    await timeseries.fetchPlotData('A', ['packet_count', 'total_volume'], T1.start, T1.stop, {
      preserveOnError: true,
    })

    expect(timeseries.plotData.packet_count![0]!.value).toBe(9)
    expect(timeseries.plotData.total_volume![0]!.value).toBe(1)
    expect(timeseries.error).toContain('volume unavailable')
  })

  it('never merges previous series across a different identity', async () => {
    const timeseries = useTimeseriesStore()
    fetchMock.mockResolvedValue(boundsResponse(1))
    await timeseries.fetchPlotData('A', ['packet_count', 'total_volume'], T0.start, T0.stop)

    fetchMock.mockImplementation((_url: string, options: { params: { metric: string } }) =>
      options.params.metric === 'total_volume'
        ? Promise.reject(new Error('volume unavailable'))
        : Promise.resolve(boundsResponse(9)),
    )
    await timeseries.fetchPlotData('B', ['packet_count', 'total_volume'], T0.start, T0.stop, {
      preserveOnError: true,
    })

    expect(timeseries.plotData.packet_count![0]!.value).toBe(9)
    expect(timeseries.plotData.total_volume).toBeUndefined()
    expect(timeseries.error).toContain('volume unavailable')
  })

  it('does not replace a failed plot with stale data when preserveOnError is not requested', async () => {
    const timeseries = useTimeseriesStore()
    fetchMock.mockResolvedValue(boundsResponse(1))
    await timeseries.fetchPlotData('A', ['packet_count'], T0.start, T0.stop)

    fetchMock.mockRejectedValue(new Error('offline'))
    await timeseries.fetchPlotData('A', ['packet_count'], T1.start, T1.stop)

    expect(timeseries.plotData).toEqual({})
    expect(timeseries.error).toContain('offline')
  })

  it('keeps both the plot error and an overlay error visible instead of masking one', async () => {
    const timeseries = useTimeseriesStore()
    timeseries.availableFeatures = ['packet_count']
    fetchMock.mockImplementation((url: string) =>
      url.endsWith('/intervals')
        ? Promise.reject(new Error('intervals down'))
        : Promise.reject(new Error('bounds down')),
    )

    await timeseries.fetchAllForUci('A', T0.start, T0.stop)

    expect(timeseries.error).toContain('bounds down')
    expect(timeseries.error).toContain('intervals down')
  })

  it('does not let a successful plot read clear an overlay error', async () => {
    const timeseries = useTimeseriesStore()
    timeseries.availableFeatures = ['packet_count']
    fetchMock.mockImplementation((url: string) =>
      url.endsWith('/intervals') ? Promise.reject(new Error('intervals down')) : Promise.resolve(boundsResponse(1)),
    )

    await timeseries.fetchAllForUci('A', T0.start, T0.stop)

    expect(timeseries.plotData.packet_count).toHaveLength(1)
    expect(timeseries.error).toBe('Failed to fetch anomaly intervals: intervals down')
  })
})

type BoundsBody = ReturnType<typeof boundsResponse>
interface BoundsDeferred {
  promise: Promise<BoundsBody>
  resolve: (value: BoundsBody) => void
  reject: (error: unknown) => void
}

/** Answer each bounds GET with a pending promise the test settles by (uci, metric, call order). */
function pendingBounds() {
  const calls: Array<{ uci: string; metric: string; call: BoundsDeferred }> = []
  fetchMock.mockImplementation((url: string, options?: { params: { uci: string; metric: string } }) => {
    if (!url.endsWith('/bounds')) return Promise.resolve({ data: [] })
    const call = deferred<BoundsBody>()
    calls.push({ uci: options!.params.uci, metric: options!.params.metric, call })
    return call.promise
  })
  const find = (uci: string, metric: string, nth = 0) => calls.filter((c) => c.uci === uci && c.metric === metric)[nth]!.call
  return { calls, find }
}

describe('cold load publishes ready features while siblings are pending', () => {
  it('publishes a settled feature immediately and restores requested order with final metadata', async () => {
    const timeseries = useTimeseriesStore()
    const { find } = pendingBounds()

    const read = timeseries.fetchPlotData('A', ['packet_count', 'total_volume'], T0.start, T0.stop)
    find('A', 'total_volume').resolve({ ...boundsResponse(2), row_count: 7 })
    await vi.waitFor(() => expect(timeseries.plotData.total_volume).toBeDefined())

    // Ready plot is visible while the sibling is still pending, unmodified.
    expect(timeseries.plotData.total_volume).toEqual(boundsResponse(2).data)
    expect(timeseries.plotData.packet_count).toBeUndefined()
    expect(timeseries.sampledPointCount).toBe(0)

    find('A', 'packet_count').resolve(boundsResponse(1))
    await read

    expect(Object.keys(timeseries.plotData)).toEqual(['packet_count', 'total_volume'])
    expect(timeseries.plotData.packet_count![0]!.value).toBe(1)
    expect(timeseries.plotData.total_volume![0]!.value).toBe(2)
    expect(timeseries.error).toBeNull()
  })

  it('shows a populated visible feature through the real store while a sibling is still pending', async () => {
    const timeseries = useTimeseriesStore()
    timeseries.availableFeatures = ['packet_count', 'total_volume']
    timeseries.visibleFeatures = ['packet_count']
    const { find } = pendingBounds()

    const load = timeseries.fetchAllForUci('A', T0.start, T0.stop)
    find('A', 'packet_count').resolve(boundsResponse(4))
    await vi.waitFor(() => expect(timeseries.visiblePlotData.packet_count).toHaveLength(1))

    expect(timeseries.isLoading).toBe(true)
    expect(timeseries.plotData.total_volume).toBeUndefined()

    find('A', 'total_volume').reject(new Error('volume unavailable'))
    await load

    expect(timeseries.isLoading).toBe(false)
    expect(timeseries.plotData.packet_count![0]!.value).toBe(4)
    expect(timeseries.plotData.total_volume).toBeUndefined()
    expect(timeseries.error).toContain('volume unavailable')
  })
})

describe.each([
  { name: 'MAC', useStore: useMacTimeseriesStore, invalidate: invalidateMacTimeseriesRequests, route: '/mac/bounds' },
  { name: 'protocol', useStore: useProtoTimeseriesStore, invalidate: invalidateProtoTimeseriesRequests, route: '/proto/bounds' },
])('$name store mirrors cold incremental publish and atomic warm refresh', ({ useStore, invalidate, route }) => {
  function pending() {
    const calls: Array<{ metric: string; seriesId: string; call: BoundsDeferred }> = []
    fetchMock.mockImplementation((url: string, options?: { params: { series_id: string; metric: string } }) => {
      if (!url.endsWith(route)) return Promise.resolve({ data: [] })
      const call = deferred<BoundsBody>()
      calls.push({ metric: options!.params.metric, seriesId: options!.params.series_id, call })
      return call.promise
    })
    return (metric: string, nth = 0) => calls.filter((c) => c.metric === metric)[nth]!.call
  }

  it('publishes a ready feature while a sibling is pending, then finalises in requested order', async () => {
    const store = useStore()
    const find = pending()
    const read = store.fetchPlotData('S', ['f1', 'f2'], T0.start, T0.stop)
    find('f2').resolve(boundsResponse(2))
    await vi.waitFor(() => expect(store.plotData.f2).toBeDefined())
    expect(store.plotData.f1).toBeUndefined()

    find('f1').resolve(boundsResponse(1))
    await read
    expect(Object.keys(store.plotData)).toEqual(['f1', 'f2'])
  })

  it('does not publish from an invalidated generation', async () => {
    const store = useStore()
    const find = pending()
    const read = store.fetchPlotData('S', ['f1'], T0.start, T0.stop)
    invalidate()
    find('f1').resolve(boundsResponse(1))
    await read
    expect(store.plotData).toEqual({})
  })

  it('keeps warm data untouched until the whole batch is ready', async () => {
    const store = useStore()
    store.plotData = { f1: boundsResponse(1).data as never, f2: boundsResponse(5).data as never }
    const old = store.plotData
    const find = pending()
    const read = store.fetchPlotData('S', ['f1', 'f2'], T1.start, T1.stop)
    find('f1').resolve(boundsResponse(9))
    await flushPromises()
    expect(store.plotData).toBe(old)

    find('f2').resolve(boundsResponse(8))
    await read
    expect(store.plotData.f1![0]!.value).toBe(9)
    expect(store.plotData.f2![0]!.value).toBe(8)
  })
})

describe('superseded generations never publish incrementally', () => {
  it('does not publish from an invalidated request', async () => {
    const timeseries = useTimeseriesStore()
    const { find } = pendingBounds()

    const read = timeseries.fetchPlotData('A', ['packet_count', 'total_volume'], T0.start, T0.stop)
    invalidateTimeseriesRequests()
    find('A', 'packet_count').resolve(boundsResponse(1))
    await flushPromises()
    expect(timeseries.plotData).toEqual({})

    find('A', 'total_volume').resolve(boundsResponse(2))
    await read
    expect(timeseries.plotData).toEqual({})
    expect(timeseries.error).toBeNull()
  })

  it('does not publish an old A completion after A->B->A, only the newest A generation', async () => {
    const timeseries = useTimeseriesStore()
    const { find } = pendingBounds()

    const readA1 = timeseries.fetchPlotData('A', ['packet_count'], T0.start, T0.stop)
    const readB = timeseries.fetchPlotData('B', ['packet_count'], T0.start, T0.stop)
    const readA2 = timeseries.fetchPlotData('A', ['packet_count'], T0.start, T0.stop)

    // Old A (same identity as the current selection, but a stale generation) and B settle first.
    find('A', 'packet_count', 0).resolve(boundsResponse(1))
    find('B', 'packet_count').resolve(boundsResponse(2))
    await Promise.all([readA1, readB])
    expect(timeseries.plotData).toEqual({})

    find('A', 'packet_count', 1).resolve(boundsResponse(3))
    await readA2
    expect(timeseries.plotData.packet_count![0]!.value).toBe(3)
  })
})

describe('warm same-selection refresh stays atomic', () => {
  it('keeps the old series untouched until the whole batch is ready, then swaps once', async () => {
    const timeseries = useTimeseriesStore()
    timeseries.plotData = {
      packet_count: boundsResponse(1).data as never,
      total_volume: boundsResponse(5).data as never,
    }
    const old = timeseries.plotData
    const { find } = pendingBounds()
    const seen: string[] = []
    const stop = timeseries.$subscribe(() => seen.push(Object.keys(timeseries.plotData).join(',')), { flush: 'sync' })

    const read = timeseries.fetchPlotData('A', ['packet_count', 'total_volume'], T1.start, T1.stop)
    find('A', 'packet_count').resolve(boundsResponse(9))
    await flushPromises()

    // One feature is ready, but the plotted data (reference and values) is the old, complete set.
    expect(timeseries.plotData).toBe(old)
    expect(timeseries.plotData.packet_count![0]!.value).toBe(1)
    expect(timeseries.plotData.total_volume![0]!.value).toBe(5)

    find('A', 'total_volume').resolve(boundsResponse(8))
    await read
    stop()

    expect(timeseries.plotData.packet_count![0]!.value).toBe(9)
    expect(timeseries.plotData.total_volume![0]!.value).toBe(8)
    expect(Object.keys(timeseries.plotData)).toEqual(['packet_count', 'total_volume'])
    // No intermediate state (no partial or empty plotData) was ever observable.
    expect(seen.length).toBeGreaterThan(0)
    for (const keys of seen) expect(keys).toBe('packet_count,total_volume')
  })
})

describe('FeaturePlot render failure recovery', () => {
  it('keeps the chart host and instance when a data update fails, then retries successfully', async () => {
    echartsMock.init.mockClear()
    echartsMock.instance.setOption.mockReset()
    echartsMock.instance.dispose.mockReset()
    echartsMock.instance.resize.mockReset()
    echartsMock.instance.getDom.mockReset()

    const wrapper = mount(FeaturePlot, {
      props: {
        title: 'Packet count',
        featureName: 'packet_count',
        data: [{ time: '2026-12-01T00:00:00Z', value: 1, lower_bound: null, upper_bound: null }],
      },
      global: {
        stubs: {
          ClientOnly: { template: '<div><slot /></div>' },
          QCard: { template: '<div><slot /></div>' },
          QCardSection: { template: '<div><slot /></div>' },
        },
      },
    })

    try {
      await flushPromises()
      await vi.waitFor(() => expect(echartsMock.instance.setOption).toHaveBeenCalledTimes(1))

      const chartHost = wrapper.get('.chart-container').element
      const chartInstance = echartsMock.instance
      expect((chartHost as HTMLElement & { __echartsInstance?: unknown }).__echartsInstance).toBe(chartInstance)

      echartsMock.instance.setOption.mockImplementationOnce(() => {
        throw new Error('synthetic setOption failure')
      })
      await wrapper.setProps({
        data: [{ time: '2026-12-01T00:00:00Z', value: 2, lower_bound: null, upper_bound: null }],
      })
      await flushPromises()
      await vi.waitFor(() => expect(wrapper.find('[data-testid="plot-render-error"]').exists()).toBe(true))

      const alert = wrapper.get('[data-testid="plot-render-error"]')
      expect(alert.attributes('role')).toBe('alert')
      expect(wrapper.get('.chart-container').element).toBe(chartHost)
      expect((chartHost as HTMLElement & { __echartsInstance?: unknown }).__echartsInstance).toBe(chartInstance)
      expect(echartsMock.init).toHaveBeenCalledTimes(1)
      expect(echartsMock.instance.dispose).not.toHaveBeenCalled()

      await wrapper.setProps({
        data: [{ time: '2026-12-01T00:00:00Z', value: 3, lower_bound: null, upper_bound: null }],
      })
      await flushPromises()
      await vi.waitFor(() => expect(wrapper.find('[data-testid="plot-render-error"]').exists()).toBe(false))

      expect(wrapper.get('.chart-container').element).toBe(chartHost)
      expect((chartHost as HTMLElement & { __echartsInstance?: unknown }).__echartsInstance).toBe(chartInstance)
      expect(echartsMock.init).toHaveBeenCalledTimes(1)
      expect(echartsMock.instance.dispose).not.toHaveBeenCalled()
    } finally {
      wrapper.unmount()
    }
  })
})
