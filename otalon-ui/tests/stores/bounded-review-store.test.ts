import { beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'

import { useDetectionStore } from '~/stores/detectionStore'
import type {
  BoundReviewEventsPage,
  BoundReviewGlobalSummary,
  BoundReviewGroupSummary,
  BoundReviewSeriesDetail,
  BoundReviewSeriesPage,
} from '~/types/api'

const get = vi.fn()
const post = vi.fn()
vi.mock('~/composables/useApi', () => ({ useApi: () => ({ get, post }) }))

const producerPage: BoundReviewSeriesPage = {
  items: [
    {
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
    },
  ],
  total: 731,
  limit: 50,
  offset: 0,
  has_more: true,
}

const producerSummary: BoundReviewGlobalSummary = {
  total: 731,
  state_counts: { NoBounds: 0, BoundViolation: 731, OK: 0 },
  event_count: 900,
  nobounds_count: 0,
}

const producerGroup: BoundReviewGroupSummary = {
  module: 'conn',
  state: 'BoundViolation',
  series_count: 731,
  event_count: 900,
  nobounds_count: 0,
  latest_event_ts: '2026-12-01T00:00:00Z',
}

const producerDetail: BoundReviewSeriesDetail = {
  item: producerPage.items[0]!,
  available_features: ['packet_count'],
  current_bounds: { lower_bounds: { packet_count: 1 }, upper_bounds: { packet_count: 10 } },
  feature_event_counts: { packet_count: 900 },
}

const producerEvents: BoundReviewEventsPage = {
  items: [
    {
      event_id: 'synthetic-event',
      ts: '2026-12-01T00:00:00Z',
      type: 'BoundViolation',
      features: ['packet_count'],
    },
  ],
  total: 900,
  limit: 100,
  offset: 0,
  has_more: true,
  module: 'conn',
  series_id: 'synthetic/source/destination',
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

function respondByRoute(url: string): unknown {
  if (url.endsWith('/summary')) return producerSummary
  if (url.endsWith('/groups')) return { items: [producerGroup], total: 1, limit: 9, offset: 0, has_more: false }
  if (url.endsWith('/detail')) return producerDetail
  if (url.endsWith('/events')) return producerEvents
  if (url.endsWith('/page')) return producerPage
  throw new Error(`Unexpected GET route: ${url}`)
}

describe('bounded Bound Review store', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    get.mockReset()
    post.mockReset()
    get.mockImplementation((url: string) => Promise.resolve(respondByRoute(url)))
  })

  it('loads the literal producer-root page and global summary in flat mode', async () => {
    const store = useDetectionStore()

    await store.refreshBoundedReview()

    expect(store.boundedReviewMode).toBe('flat')
    expect(store.boundedReviewPage).toEqual(producerPage)
    expect(store.boundedReviewSummary).toEqual(producerSummary)
    expect(store.boundedReviewPage!.items.length).toBeLessThanOrEqual(store.boundedReviewPage!.limit)
    expect(get).toHaveBeenCalledWith('/api/v1/operations/bounds/page', {
      sort: 'state',
      direction: 'asc',
      limit: 50,
      offset: 0,
    })
    expect(get).toHaveBeenCalledWith('/api/v1/operations/bounds/summary', {})
    expect(get).not.toHaveBeenCalledWith('/api/v1/operations/bounds/groups', expect.anything())
    expect(get).not.toHaveBeenCalledWith('/api/v1/operations/bounds/detail', expect.anything())
  })

  it('sends repeated state arrays to page and groups but never narrows global summary by states', async () => {
    const store = useDetectionStore()

    await store.setBoundedReviewQuery({
      module: 'conn',
      states: ['BoundViolation', 'NoBounds'],
      from: '2026-12-01T00:00:00Z',
      since: '2026-11-30T00:00:00Z',
      to: '2026-12-02T00:00:00Z',
      q: 'synthetic',
    })

    expect(get).toHaveBeenCalledWith('/api/v1/operations/bounds/page', {
      from: '2026-12-01T00:00:00Z',
      to: '2026-12-02T00:00:00Z',
      module: 'conn',
      states: ['BoundViolation', 'NoBounds'],
      q: 'synthetic',
      sort: 'state',
      direction: 'asc',
      limit: 50,
      offset: 0,
    })
    expect(get).toHaveBeenCalledWith('/api/v1/operations/bounds/summary', {
      from: '2026-12-01T00:00:00Z',
      to: '2026-12-02T00:00:00Z',
      module: 'conn',
      q: 'synthetic',
    })

    await store.setBoundedReviewMode('groups')
    expect(get).toHaveBeenCalledWith('/api/v1/operations/bounds/groups', {
      from: '2026-12-01T00:00:00Z',
      to: '2026-12-02T00:00:00Z',
      module: 'conn',
      states: ['BoundViolation', 'NoBounds'],
      q: 'synthetic',
      limit: 9,
      offset: 0,
    })
    expect(store.boundedReviewSummary).toEqual(producerSummary)
  })

  it('does not refetch global summary when only selected states change', async () => {
    const store = useDetectionStore()
    await store.refreshBoundedReview()
    get.mockClear()

    await store.setBoundedReviewQuery({ states: ['OK'] })

    expect(get.mock.calls.some(([url]) => url.endsWith('/summary'))).toBe(false)
    expect(get).toHaveBeenCalledWith('/api/v1/operations/bounds/page', {
      states: ['OK'],
      sort: 'state',
      direction: 'asc',
      limit: 50,
      offset: 0,
    })
  })

  it('keeps pagination replacement bounded and resets an out-of-range offset once', async () => {
    const store = useDetectionStore()
    const firstPage = producerPage
    const outOfRangePage = { ...producerPage, items: [], total: 50, offset: 75, has_more: false }
    const resetPage = { ...producerPage, total: 50, has_more: true }
    let initialOffsetZero = true
    get.mockImplementation((url: string, params: Record<string, unknown>) => {
      if (url.endsWith('/page')) {
        if (params.offset === 75) return Promise.resolve(outOfRangePage)
        if (initialOffsetZero) {
          initialOffsetZero = false
          return Promise.resolve(firstPage)
        }
        return Promise.resolve(resetPage)
      }
      return Promise.resolve(respondByRoute(url))
    })

    await store.loadBoundedReviewPage(0)
    expect(store.boundedReviewPage).toEqual(firstPage)
    await store.loadBoundedReviewPage(75)

    expect(get.mock.calls.filter(([url]) => url.endsWith('/page')).map(([, params]) => params.offset)).toEqual([
      0,
      75,
      0,
    ])
    expect(store.boundedReviewQuery.offset).toBe(0)
    expect(store.boundedReviewPage).toEqual(resetPage)
  })

  it('retains valid rows on same-query failure and recovers on refresh', async () => {
    const store = useDetectionStore()
    await store.loadBoundedReviewPage()
    let rejectNextPage = true
    get.mockImplementation((url: string) => {
      if (url.endsWith('/page') && rejectNextPage) {
        rejectNextPage = false
        return Promise.reject(new Error('temporary page failure'))
      }
      return Promise.resolve(respondByRoute(url))
    })

    await store.refreshBoundedReview()
    expect(store.boundedReviewPage).toEqual(producerPage)
    expect(store.boundedReviewPageError).toBe('temporary page failure')
    expect(store.boundedReviewPageLoading).toBe(false)

    await store.refreshBoundedReview()
    expect(store.boundedReviewPage).toEqual(producerPage)
    expect(store.boundedReviewPageError).toBeNull()
  })

  it('replaces rather than accumulates pages across repeated refreshes', async () => {
    const store = useDetectionStore()
    await store.refreshBoundedReview()
    const nextPage = { ...producerPage, items: [], offset: 0, has_more: true }
    get.mockImplementation((url: string) =>
      Promise.resolve(url.endsWith('/page') ? nextPage : respondByRoute(url)),
    )

    await store.refreshBoundedReview()
    await store.refreshBoundedReview()

    expect(store.boundedReviewPage).toEqual(nextPage)
    expect(store.boundedReviewPage!.items).toHaveLength(0)
    expect(store.boundedReviewPage!.items.length).toBeLessThanOrEqual(store.boundedReviewPage!.limit)
  })

  it('loads groups lazily, requests only one child at a time, and replaces its current page', async () => {
    const store = useDetectionStore()
    await store.setBoundedReviewMode('groups')

    expect(store.boundedReviewGroups?.items).toEqual([producerGroup])
    expect(store.boundedReviewChildPage).toBeNull()
    expect(get).not.toHaveBeenCalledWith('/api/v1/operations/bounds/detail', expect.anything())

    const childDeferred = deferred<BoundReviewSeriesPage>()
    get.mockImplementation((url: string) => {
      if (url.endsWith('/page')) return childDeferred.promise
      return Promise.resolve(respondByRoute(url))
    })
    const firstChild = store.loadBoundedReviewChild(producerGroup, 0)
    const otherGroup: BoundReviewGroupSummary = { ...producerGroup, module: 'mac_traffic', state: 'OK' }
    const secondChild = store.loadBoundedReviewChild(otherGroup, 25)
    childDeferred.resolve(producerPage)
    await Promise.all([firstChild, secondChild])

    const childCalls = get.mock.calls.filter(([url]) => url.endsWith('/page'))
    expect(childCalls).toHaveLength(2)
    expect(childCalls[0]![1]).toMatchObject({
      module: 'conn',
      states: ['BoundViolation'],
      sort: 'state',
      direction: 'asc',
      limit: 50,
      offset: 0,
    })
    expect(childCalls[1]![1]).toMatchObject({ module: 'mac_traffic', states: ['OK'], offset: 25 })
    expect(store.boundedReviewChildGroup).toEqual(otherGroup)
    expect(store.boundedReviewChildPage).toEqual(producerPage)

    const secondPage = { ...producerPage, items: [], offset: 25 }
    get.mockImplementation((url: string) =>
      Promise.resolve(url.endsWith('/page') ? secondPage : respondByRoute(url)),
    )
    await store.loadBoundedReviewChild(otherGroup, 25)
    expect(store.boundedReviewChildPage).toEqual(secondPage)
    expect(store.boundedReviewChildPage?.items).toHaveLength(0)
  })

  it('keeps an explicit empty state selection empty and makes no page, group, or child reads', async () => {
    const store = useDetectionStore()
    await store.setBoundedReviewQuery({ states: [] })

    expect(store.boundedReviewVisibleRows).toEqual([])
    expect(store.boundedReviewSummary).toEqual(producerSummary)
    expect(get.mock.calls.map(([url]) => url)).toEqual(['/api/v1/operations/bounds/summary'])

    await store.setBoundedReviewMode('groups')
    expect(get.mock.calls.every(([url]) => url.endsWith('/summary'))).toBe(true)
    await store.loadBoundedReviewChild(producerGroup)
    expect(get.mock.calls.every(([url]) => url.endsWith('/summary'))).toBe(true)
  })

  it('preserves exact slash-bearing tuple identity and distinguishes the same ID across modules', () => {
    const store = useDetectionStore()
    store.selectBoundedReviewSeries({ module: 'conn', series_id: 'same/slash/id' })
    expect(store.boundedReviewSelection).toEqual({ module: 'conn', series_id: 'same/slash/id' })
    store.selectBoundedReviewSeries({ module: 'proto_traffic', series_id: 'same/slash/id' })
    expect(store.boundedReviewSelection).toEqual({ module: 'proto_traffic', series_id: 'same/slash/id' })
  })

  it('loads exact detail before the first event page and preserves full-window feature counts', async () => {
    const store = useDetectionStore()
    store.selectBoundedReviewSeries({ module: 'conn', series_id: 'synthetic/source/destination' })
    const detailDeferred = deferred<BoundReviewSeriesDetail>()
    const eventDeferred = deferred<BoundReviewEventsPage>()
    const eventStarted = deferred<undefined>()
    get.mockImplementation((url: string) => {
      if (url.endsWith('/detail')) return detailDeferred.promise
      if (url.endsWith('/events')) {
        eventStarted.resolve(undefined)
        return eventDeferred.promise
      }
      return Promise.resolve(respondByRoute(url))
    })

    const loading = store.loadBoundedReviewDetail()
    expect(get).toHaveBeenCalledTimes(1)
    expect(get).toHaveBeenCalledWith('/api/v1/operations/bounds/detail', {
      module: 'conn',
      series_id: 'synthetic/source/destination',
    })
    detailDeferred.resolve(producerDetail)
    await eventStarted.promise
    expect(get).toHaveBeenCalledTimes(2)
    expect(get).toHaveBeenLastCalledWith('/api/v1/operations/bounds/events', {
      module: 'conn',
      series_id: 'synthetic/source/destination',
      limit: 100,
      offset: 0,
    })
    eventDeferred.resolve(producerEvents)
    await loading

    expect(store.boundedReviewDetail?.feature_event_counts).toEqual({ packet_count: 900 })
    expect(store.boundedReviewEvents).toEqual(producerEvents)
    expect(store.boundedReviewDetail?.feature_event_counts.packet_count).not.toBe(
      store.boundedReviewEvents?.items.length,
    )
  })

  it('does not fetch events for a truthful trained no-event detail', async () => {
    const store = useDetectionStore()
    store.selectBoundedReviewSeries({ module: 'conn', series_id: 'trained/no-events' })
    const trainedNoEvents: BoundReviewSeriesDetail = {
      item: {
        ...producerDetail.item,
        series_id: 'trained/no-events',
        state: 'OK',
        has_bounds: true,
        violation_count: 0,
        nobounds_count: 0,
        latest_event_ts: null,
        latest_event_type: null,
        affected_features: [],
        ok: true,
      },
      available_features: ['packet_count'],
      current_bounds: { lower_bounds: { packet_count: 1 }, upper_bounds: { packet_count: 10 } },
      feature_event_counts: {},
    }
    get.mockImplementation((url: string) =>
      Promise.resolve(url.endsWith('/detail') ? trainedNoEvents : respondByRoute(url)),
    )

    await store.loadBoundedReviewDetail()

    expect(store.boundedReviewDetail).toEqual(trainedNoEvents)
    expect(store.boundedReviewEvents).toBeNull()
    expect(get.mock.calls.map(([url]) => url)).toEqual(['/api/v1/operations/bounds/detail'])
  })

  it('fetches event evidence for a NoBounds selection', async () => {
    const store = useDetectionStore()
    store.selectBoundedReviewSeries({ module: 'conn', series_id: 'without/bounds' })
    const noBoundsDetail: BoundReviewSeriesDetail = {
      ...producerDetail,
      item: {
        ...producerDetail.item,
        series_id: 'without/bounds',
        state: 'NoBounds',
        has_bounds: false,
        violation_count: 4,
        nobounds_count: 4,
        latest_event_type: 'NoBounds',
      },
      current_bounds: { lower_bounds: {}, upper_bounds: {} },
      feature_event_counts: {},
    }
    const noBoundsEvents = { ...producerEvents, series_id: 'without/bounds' }
    get.mockImplementation((url: string) =>
      Promise.resolve(
        url.endsWith('/detail') ? noBoundsDetail : url.endsWith('/events') ? noBoundsEvents : respondByRoute(url),
      ),
    )

    await store.loadBoundedReviewDetail()

    expect(store.boundedReviewDetail?.item.state).toBe('NoBounds')
    expect(store.boundedReviewEvents).toEqual(noBoundsEvents)
    expect(get.mock.calls.map(([url]) => url)).toEqual([
      '/api/v1/operations/bounds/detail',
      '/api/v1/operations/bounds/events',
    ])
  })

  it('rejects stale page success and stale selection errors while clearing current loading flags', async () => {
    const store = useDetectionStore()
    const stalePage = deferred<BoundReviewSeriesPage>()
    get.mockImplementationOnce(() => stalePage.promise)
    const oldPageRequest = store.loadBoundedReviewPage()
    const freshPage = { ...producerPage, items: [], total: 0, has_more: false }
    get.mockImplementation((url: string) => Promise.resolve(url.endsWith('/page') ? freshPage : respondByRoute(url)))
    await store.setBoundedReviewQuery({ module: 'mac_traffic' })
    stalePage.resolve(producerPage)
    await oldPageRequest
    expect(store.boundedReviewPage).toEqual(freshPage)
    expect(store.boundedReviewPageLoading).toBe(false)

    const oldSelectionDetail = deferred<BoundReviewSeriesDetail>()
    get.mockImplementationOnce(() => oldSelectionDetail.promise)
    store.selectBoundedReviewSeries({ module: 'conn', series_id: 'old/id' })
    const oldDetailRequest = store.loadBoundedReviewDetail()
    store.selectBoundedReviewSeries({ module: 'conn', series_id: 'new/id' })
    oldSelectionDetail.reject({ message: 'stale detail failure' })
    await oldDetailRequest
    expect(store.boundedReviewDetailError).toBeNull()
    expect(store.boundedReviewDetailLoading).toBe(false)
  })

  it('rejects late page errors from a superseded query without replacing fresh rows or error state', async () => {
    const store = useDetectionStore()
    const stalePage = deferred<BoundReviewSeriesPage>()
    get.mockImplementationOnce(() => stalePage.promise)
    const staleRequest = store.loadBoundedReviewPage()
    const freshPage = { ...producerPage, items: [], total: 0, has_more: false }
    get.mockImplementation((url: string) => Promise.resolve(url.endsWith('/page') ? freshPage : respondByRoute(url)))

    await store.setBoundedReviewQuery({ module: 'mac_traffic' })
    stalePage.reject({ message: 'late stale failure' })
    await staleRequest

    expect(store.boundedReviewPage).toEqual(freshPage)
    expect(store.boundedReviewPageError).toBeNull()
    expect(store.boundedReviewPageLoading).toBe(false)
  })

  it('rejects a page response made stale by mode change and settles the active mode loading state', async () => {
    const store = useDetectionStore()
    const stalePage = deferred<BoundReviewSeriesPage>()
    get.mockImplementationOnce(() => stalePage.promise)
    const oldPageRequest = store.loadBoundedReviewPage()
    get.mockImplementation((url: string) => Promise.resolve(respondByRoute(url)))

    await store.setBoundedReviewMode('groups')
    stalePage.resolve({ ...producerPage, items: [], total: 0, has_more: false })
    await oldPageRequest

    expect(store.boundedReviewMode).toBe('groups')
    expect(store.boundedReviewGroups).not.toBeNull()
    expect(store.boundedReviewPage).toBeNull()
    expect(store.boundedReviewPageLoading).toBe(false)
    expect(store.boundedReviewGroupsLoading).toBe(false)
  })

  it('rejects late event errors after a window change and keeps selection independent', async () => {
    const store = useDetectionStore()
    const selection = { module: 'conn' as const, series_id: 'same/id' }
    store.selectBoundedReviewSeries(selection)
    const delayedEvents = deferred<BoundReviewEventsPage>()
    get.mockImplementationOnce(() => delayedEvents.promise)
    const eventsRequest = store.loadBoundedReviewEvents()

    await store.setBoundedReviewQuery({ from: '2026-12-01T00:00:00Z' })
    delayedEvents.reject({ message: 'stale event failure' })
    await eventsRequest

    expect(store.boundedReviewSelection).toEqual(selection)
    expect(store.boundedReviewEvents).toBeNull()
    expect(store.boundedReviewEventsError).toBeNull()
    expect(store.boundedReviewEventsLoading).toBe(false)
  })

  it('keeps selection on mode changes and a normal refresh preserves page and selection', async () => {
    const store = useDetectionStore()
    await store.refreshBoundedReview()
    const page = store.boundedReviewPage
    const selection = { module: 'conn' as const, series_id: 'synthetic/source/destination' }
    store.selectBoundedReviewSeries(selection)

    await store.refreshBoundedReview()
    expect(store.boundedReviewPage).toEqual(page)
    expect(store.boundedReviewPage!.items.length).toBeLessThanOrEqual(store.boundedReviewPage!.limit)
    expect(store.boundedReviewSelection).toEqual(selection)

    await store.setBoundedReviewMode('groups')
    expect(store.boundedReviewSelection).toEqual(selection)
  })

  it('performs bounded reads only and never calls any write API', async () => {
    const store = useDetectionStore()
    await store.refreshBoundedReview()
    await store.setBoundedReviewMode('groups')
    await store.loadBoundedReviewChild(producerGroup)
    store.selectBoundedReviewSeries({ module: 'conn', series_id: 'synthetic/source/destination' })
    await store.loadBoundedReviewDetail()
    await store.loadBoundedReviewEvents(0, 100)
    await store.setBoundedReviewQuery({ states: [] })

    expect(get.mock.calls.every(([url]) => url.startsWith('/api/v1/operations/bounds/'))).toBe(true)
    expect(post).not.toHaveBeenCalled()
  })
})
