/**
 * Selector page cancellation / supersession contract, exercised through the
 * real Pinia source stores and the real `~/utils/selector-page-state` module.
 * Only `useApi().get` is replaced, by an AbortSignal-aware pending promise.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'

import { useConnectionsStore } from '~/stores/connectionsStore'
import { useMacSourcesStore } from '~/stores/macSourcesStore'
import { useProtoSourcesStore } from '~/stores/protoSourcesStore'
import type {
  SelectorAlarmPageResponse,
  SelectorDetailResponse,
  SelectorPageResponse,
  SelectorSource,
} from '~/types/api'

const PAGE_URL = '/api/v1/timeseries/selectors/page'
const DETAIL_URL = '/api/v1/timeseries/selectors/detail'
const ALARM_URL = '/api/v1/timeseries/selectors/alarm-page'

interface GetOptions {
  signal?: AbortSignal
  timeout?: number
  retry?: number
}

interface PendingCall {
  url: string
  params: Record<string, unknown>
  options: GetOptions | undefined
  signal: AbortSignal
  resolve: (value: SelectorPageResponse) => void
  reject: (error: unknown) => void
}

const get = vi.fn()
vi.mock('~/composables/useApi', () => ({
  useApi: () => ({ get: (...args: unknown[]) => get(...args) }),
}))

/** Page reads started through the mock, in call order. */
let pageCalls: PendingCall[] = []
/** When true the mock transport rejects with AbortError as soon as the signal aborts. */
let rejectOnAbort = true

function abortError(): Error {
  return Object.assign(new Error('The operation was aborted'), { name: 'AbortError' })
}

function pageFor(source: SelectorSource, marker: string, patch: Partial<SelectorPageResponse> = {}): SelectorPageResponse {
  // A non-empty default keeps the store's expired-offset reset (empty page past total) out of play.
  return {
    items: [{ series_id: marker, module: source }],
    total: 200,
    limit: 50,
    offset: 0,
    has_more: false,
    source,
    start: '',
    stop: '',
    silent_profiled_total: 0,
    work_scope: 'global_grouping_scan',
    ...patch,
  } as unknown as SelectorPageResponse
}

function installGet(): void {
  get.mockReset()
  get.mockImplementation((url: string, params: Record<string, unknown> = {}, options?: GetOptions) => {
    if (url === DETAIL_URL) {
      return Promise.resolve({
        item: { series_id: String(params.series_id), module: params.source },
        work_scope: 'global_metadata_scan',
      } as unknown as SelectorDetailResponse)
    }
    if (url === ALARM_URL) {
      return Promise.resolve({
        items: [],
        total: 0,
        limit: 100,
        offset: 0,
        has_more: false,
        badge: { features: ['packet_count'], state: 'BoundViolation' },
      } as SelectorAlarmPageResponse)
    }
    if (url !== PAGE_URL) return Promise.reject(new Error(`Unexpected GET route: ${url}`))

    return new Promise<SelectorPageResponse>((resolve, reject) => {
      const signal = options?.signal
      if (!signal) {
        reject(new Error('selector page read must carry an AbortSignal'))
        return
      }
      const settle = <T>(fn: (value: T) => void) => (value: T) => {
        fn(value)
      }
      signal.addEventListener('abort', () => {
        if (rejectOnAbort) settle(reject)(signal.reason ?? abortError())
      })
      pageCalls.push({
        url,
        params,
        options,
        signal,
        resolve: settle(resolve),
        reject: settle(reject),
      })
    })
  })
}

const sources = [
  { name: 'conn' as const, create: () => useConnectionsStore() },
  { name: 'mac_traffic' as const, create: () => useMacSourcesStore() },
  { name: 'proto_traffic' as const, create: () => useProtoSourcesStore() },
]

describe.each(sources)('selector page cancellation: $name store', ({ name, create }) => {
  beforeEach(() => {
    setActivePinia(createPinia())
    pageCalls = []
    rejectOnAbort = true
    installGet()
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it('aborts the previous page signal on supersede and lets the latest read win', async () => {
    const store = create()
    const first = store.loadSelectorPage(0, 50)
    expect(pageCalls).toHaveLength(1)
    expect(pageCalls[0]!.signal.aborted).toBe(false)
    expect(store.selectorPageLoading).toBe(true)

    const second = store.loadSelectorPage(50, 50)
    expect(pageCalls).toHaveLength(2)
    expect(pageCalls[0]!.signal.aborted).toBe(true)
    expect(pageCalls[1]!.signal.aborted).toBe(false)
    expect(pageCalls[0]!.signal).not.toBe(pageCalls[1]!.signal)

    const latest = pageFor(name, 'latest', { offset: 50, total: 120 })
    pageCalls[1]!.resolve(latest)
    await Promise.all([first, second])

    expect(store.selectorPage).toEqual(latest)
    expect(store.selectorPageLoading).toBe(false)
    expect(store.selectorPageError).toBeNull()
  })

  it('aborts the previous signal when a query change supersedes an in-flight page read', async () => {
    const store = create()
    const first = store.loadSelectorPage()
    const second = store.setSelectorQuery({ q: 'needle' })

    expect(pageCalls).toHaveLength(2)
    expect(pageCalls[0]!.signal.aborted).toBe(true)
    expect(pageCalls[1]!.signal.aborted).toBe(false)
    expect(pageCalls[1]!.params.q).toBe('needle')

    const latest = pageFor(name, 'needle-result')
    pageCalls[1]!.resolve(latest)
    await Promise.all([first, second])
    expect(store.selectorPage).toEqual(latest)
    expect(store.selectorPageLoading).toBe(false)
    expect(store.selectorPageError).toBeNull()
  })

  it('cancelSelectorPage on unload aborts the read, clears loading, and retains selection, detail and evidence', async () => {
    const store = create()
    store.selectSelectorSeries('selected/exact/id')
    await store.loadSelectorDetail()
    expect(store.selectorDetail?.item.series_id).toBe('selected/exact/id')
    expect(store.selectorAlarmPage?.badge.features).toEqual(['packet_count'])
    const detail = store.selectorDetail
    const evidence = store.selectorAlarmPage

    const read = store.loadSelectorPage()
    expect(store.selectorPageLoading).toBe(true)
    expect(pageCalls).toHaveLength(1)

    store.cancelSelectorPage()

    expect(pageCalls[0]!.signal.aborted).toBe(true)
    expect(store.selectorPageLoading).toBe(false)
    await read
    expect(store.selectorPageLoading).toBe(false)
    expect(store.selectorPageError).toBeNull()
    expect(store.selectorSelectedSeriesId).toBe('selected/exact/id')
    expect(store.selectorDetail).toEqual(detail)
    expect(store.selectorAlarmPage).toEqual(evidence)
    expect(store.selectorDetailLoading).toBe(false)
    expect(store.selectorAlarmPageLoading).toBe(false)
  })

  it('cancelSelectorPage is a harmless no-op when no page read is in flight', () => {
    const store = create()
    store.cancelSelectorPage()
    expect(store.selectorPageLoading).toBe(false)
    expect(store.selectorPageError).toBeNull()
    expect(pageCalls).toHaveLength(0)
  })

  it('does not let a late old success touch the newer read loading state or page', async () => {
    rejectOnAbort = false
    const store = create()
    const first = store.loadSelectorPage()
    const second = store.loadSelectorPage(50, 50)
    expect(pageCalls[0]!.signal.aborted).toBe(true)

    pageCalls[0]!.resolve(pageFor(name, 'stale-old'))
    await first
    expect(store.selectorPage).toBeNull()
    expect(store.selectorPageLoading).toBe(true)
    expect(store.selectorPageError).toBeNull()

    const latest = pageFor(name, 'fresh', { offset: 50 })
    pageCalls[1]!.resolve(latest)
    await second
    expect(store.selectorPage).toEqual(latest)
    expect(store.selectorPageLoading).toBe(false)
  })

  it('does not let a late old rejection set an error or clear the newer read loading state', async () => {
    rejectOnAbort = false
    const store = create()
    const first = store.loadSelectorPage()
    const second = store.loadSelectorPage(50, 50)

    pageCalls[0]!.reject(new Error('late old failure'))
    await first
    expect(store.selectorPageError).toBeNull()
    expect(store.selectorPageLoading).toBe(true)

    const latest = pageFor(name, 'fresh', { offset: 50 })
    pageCalls[1]!.resolve(latest)
    await second
    expect(store.selectorPage).toEqual(latest)
    expect(store.selectorPageError).toBeNull()
    expect(store.selectorPageLoading).toBe(false)
  })

  it('ignores a late old settle after cancel and does not touch a read started afterwards', async () => {
    rejectOnAbort = false
    const store = create()
    const cancelled = store.loadSelectorPage()
    store.cancelSelectorPage()
    expect(store.selectorPageLoading).toBe(false)

    const next = store.loadSelectorPage(50, 50)
    expect(store.selectorPageLoading).toBe(true)

    pageCalls[0]!.reject(new Error('late cancelled failure'))
    await cancelled
    expect(store.selectorPageError).toBeNull()
    expect(store.selectorPageLoading).toBe(true)

    pageCalls[1]!.resolve(pageFor(name, 'after-cancel', { offset: 50 }))
    await next
    expect(store.selectorPageLoading).toBe(false)
    expect(store.selectorPageError).toBeNull()
  })

  it('clearing q to the empty string sends the latest empty query and supersedes the prior search', async () => {
    const store = create()
    const search = store.setSelectorQuery({ q: 'needle' })
    const clear = store.setSelectorQuery({ q: '' })

    expect(pageCalls).toHaveLength(2)
    expect(pageCalls[0]!.signal.aborted).toBe(true)
    expect(pageCalls[0]!.params.q).toBe('needle')
    expect(Object.hasOwn(pageCalls[1]!.params, 'q')).toBe(true)
    expect(pageCalls[1]!.params.q).toBe('')
    expect(store.selectorQuery.q).toBe('')

    const latest = pageFor(name, 'cleared')
    pageCalls[1]!.resolve(latest)
    await Promise.all([search, clear])
    expect(store.selectorPage).toEqual(latest)
    expect(store.selectorPageLoading).toBe(false)
    expect(store.selectorPageError).toBeNull()
  })

  it('passes a source-appropriate finite timeout and zero retries on every page read', async () => {
    const store = create()
    const first = store.loadSelectorPage()
    const second = store.loadSelectorPage(50, 50)
    const third = store.setSelectorQuery({ q: 'x' })
    for (const call of pageCalls) call.resolve(pageFor(name, 'any'))
    await Promise.all([first, second, third])

    expect(pageCalls).toHaveLength(3)
    for (const call of pageCalls) {
      expect(call.url).toBe(PAGE_URL)
      expect(call.options).toEqual({ signal: expect.any(AbortSignal), timeout: name === 'proto_traffic' ? 60_000 : 15_000, retry: 0 })
      expect(Object.keys(call.options!).sort()).toEqual(['retry', 'signal', 'timeout'])
    }
  })

  it('surfaces a finite timeout as an error, clears loading, and retains the last valid page', async () => {
    const store = create()
    const valid = pageFor(name, 'valid')
    const warm = store.loadSelectorPage()
    pageCalls[0]!.resolve(valid)
    await warm
    expect(store.selectorPage).toEqual(valid)

    vi.useFakeTimers()
    const read = store.refreshSelectorPage()
    const timeoutMs = name === 'proto_traffic' ? 60_000 : 15_000
    expect(pageCalls[1]!.options?.timeout).toBe(timeoutMs)
    expect(store.selectorPageLoading).toBe(true)

    await vi.advanceTimersByTimeAsync(timeoutMs - 1)
    expect(store.selectorPageLoading).toBe(true)
    expect(store.selectorPageError).toBeNull()

    await vi.advanceTimersByTimeAsync(1)
    await read
    expect(store.selectorPageError).toBe(`Request timed out after ${timeoutMs}ms`)
    expect(store.selectorPageLoading).toBe(false)
    expect(store.selectorPage).toEqual(valid)
  })
})
