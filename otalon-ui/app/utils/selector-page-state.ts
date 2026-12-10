import { useApi } from '~/composables/useApi'
import type {
  SelectorAlarmPageResponse,
  SelectorAlarmPageQuery,
  SelectorDetailQuery,
  SelectorDetailResponse,
  SelectorPageQuery,
  SelectorPageResponse,
  SelectorSort,
  SelectorSource,
  SelectorState,
} from '~/types/api'

export interface SelectorPageState {
  selectorQuery: SelectorPageQuery
  selectorPage: SelectorPageResponse | null
  selectorPageLoading: boolean
  selectorPageError: string | null
  selectorSelectedSeriesId: string | null
  selectorDetail: SelectorDetailResponse | null
  selectorDetailLoading: boolean
  selectorDetailError: string | null
  selectorAlarmPage: SelectorAlarmPageResponse | null
  selectorAlarmPageLoading: boolean
  selectorAlarmPageError: string | null
}

export interface SelectorQueryPatch {
  start?: string
  stop?: string
  nonzero?: boolean
  fields?: string[]
  q?: string
  source_q?: string
  destination_q?: string
  protocol_q?: string
  alarm_group_id?: string
  alarm_group_ids?: string[]
  include_silent_profiled?: boolean
  state?: SelectorState
  sort?: SelectorSort
  direction?: 'asc' | 'desc'
}

type SelectorStoreContext = SelectorPageState

/**
 * Wire representation of the loaded alarm-group scope for the selector GET calls.
 *
 * ofetch/ufo drops an empty array from the query string, which the API would read
 * as an omitted (default first-50) scope. The semantic state stays ``[]``; only the
 * transport parameter becomes the exact singleton ``['']`` (serialized as
 * ``alarm_group_ids=``), which the API normalizes back to an explicit empty scope.
 * Omitted stays absent and nonempty lists stay repeated values.
 */
function alarmGroupIdsWire(ids: string[] | undefined): { alarm_group_ids?: string[] } {
  if (ids === undefined) return {}
  return { alarm_group_ids: ids.length === 0 ? [''] : [...ids] }
}

interface SelectorSequences {
  query: number
  page: number
  window: number
  selection: number
  scope: number
  detail: number
  alarm: number
}

const sequences = new WeakMap<object, SelectorSequences>()
const pageControllers = new WeakMap<object, AbortController>()
const detailWindows = new WeakMap<object, { seriesId: string; start: string; stop: string }>()

function getSequences(store: object): SelectorSequences {
  let value = sequences.get(store)
  if (!value) {
    value = { query: 0, page: 0, window: 0, selection: 0, scope: 0, detail: 0, alarm: 0 }
    sequences.set(store, value)
  }
  return value
}

function errorMessage(error: unknown): string {
  if (error instanceof Error) return error.message
  if (error && typeof error === 'object' && 'message' in error) return String(error.message)
  return 'An unknown error occurred'
}

export function createSelectorPageState(source: SelectorSource): SelectorPageState {
  return {
    selectorQuery: {
      source,
      start: '',
      stop: '',
      nonzero: false,
      fields: [],
      include_silent_profiled: false,
      sort: 'identity',
      direction: 'asc',
      limit: 50,
      offset: 0,
    },
    selectorPage: null,
    selectorPageLoading: false,
    selectorPageError: null,
    selectorSelectedSeriesId: null,
    selectorDetail: null,
    selectorDetailLoading: false,
    selectorDetailError: null,
    selectorAlarmPage: null,
    selectorAlarmPageLoading: false,
    selectorAlarmPageError: null,
  }
}

/** Replace the current bounded selector page; this never accumulates prior pages. */
export async function loadSelectorPage(
  store: SelectorStoreContext,
  offset = store.selectorQuery.offset,
  limit = store.selectorQuery.limit,
): Promise<void> {
  const sequence = getSequences(store)
  pageControllers.get(store)?.abort()
  const request = ++sequence.page
  const controller = new AbortController()
  pageControllers.set(store, controller)
  // Cold protocol vocabulary resolution predates this page lifecycle and may take
  // more than 15 seconds. Keep its former finite transport budget without retries.
  const timeoutMs = store.selectorQuery.source === 'proto_traffic' ? 60_000 : 15_000
  const deadline = setTimeout(() => {
    controller.abort(Object.assign(new Error(`Request timed out after ${timeoutMs}ms`), { name: 'TimeoutError' }))
  }, timeoutMs)
  const queryRevision = sequence.query
  const boundedLimit = Math.max(1, Math.min(250, Math.floor(limit)))
  const boundedOffset = Math.max(0, Math.floor(offset))
  store.selectorQuery.offset = boundedOffset
  store.selectorQuery.limit = boundedLimit
  store.selectorPageLoading = true
  store.selectorPageError = null

  const query = store.selectorQuery
  const params: Record<string, unknown> = {
    source: query.source,
    start: query.start,
    stop: query.stop,
    nonzero: query.nonzero,
    fields: query.fields,
    include_silent_profiled: query.include_silent_profiled,
    sort: query.sort,
    direction: query.direction,
    limit: boundedLimit,
    offset: boundedOffset,
  }
  for (const key of [
    'q',
    'source_q',
    'destination_q',
    'protocol_q',
    'alarm_group_id',
    'state',
  ] as const) {
    if (query[key] !== undefined) params[key] = query[key]
  }
  Object.assign(params, alarmGroupIdsWire(query.alarm_group_ids))

  try {
    const page = await useApi().get<SelectorPageResponse>(
      '/api/v1/timeseries/selectors/page',
      params,
      { signal: controller.signal, timeout: timeoutMs, retry: 0 },
    )
    if (sequence.page !== request || sequence.query !== queryRevision) return

    if (page.items.length === 0 && boundedOffset > 0 && page.offset >= page.total) {
      store.selectorQuery.offset = 0
      await loadSelectorPage(store, 0, boundedLimit)
      return
    }
    store.selectorPage = page
  } catch (error: unknown) {
    if (sequence.page === request && sequence.query === queryRevision) {
      store.selectorPageError = errorMessage(error)
    }
  } finally {
    clearTimeout(deadline)
    if (sequence.page === request) {
      store.selectorPageLoading = false
      pageControllers.delete(store)
    }
  }
}

/** Abort the owned selector page read without touching selection or evidence reads. */
export function cancelSelectorPage(store: SelectorStoreContext): void {
  const sequence = getSequences(store)
  sequence.page += 1
  pageControllers.get(store)?.abort()
  pageControllers.delete(store)
  store.selectorPageLoading = false
}

/** Change population filters atomically and reset pagination to the first page. */
export async function setSelectorQuery(store: SelectorStoreContext, patch: SelectorQueryPatch): Promise<void> {
  const sequence = getSequences(store)
  const previous = store.selectorQuery
  const changed = Object.keys(patch).some((key) => {
    const field = key as keyof SelectorQueryPatch
    return JSON.stringify(previous[field]) !== JSON.stringify(patch[field])
  })
  if (!changed) return

  const windowChanged = patch.start !== undefined && patch.start !== previous.start
    || patch.stop !== undefined && patch.stop !== previous.stop
  const scopeChanged = Object.hasOwn(patch, 'alarm_group_id')
    && patch.alarm_group_id !== previous.alarm_group_id
    || Object.hasOwn(patch, 'alarm_group_ids')
      && JSON.stringify(patch.alarm_group_ids) !== JSON.stringify(previous.alarm_group_ids)
  Object.assign(store.selectorQuery, patch, { offset: 0 })
  sequence.query += 1
  sequence.page += 1
  store.selectorPage = null
  store.selectorPageError = null
  if (windowChanged) {
    sequence.window += 1
    sequence.detail += 1
    sequence.alarm += 1
    store.selectorDetail = null
    store.selectorDetailError = null
    store.selectorDetailLoading = false
    store.selectorAlarmPage = null
    store.selectorAlarmPageError = null
    store.selectorAlarmPageLoading = false
  } else if (scopeChanged) {
    sequence.scope += 1
    sequence.alarm += 1
    store.selectorAlarmPage = null
    store.selectorAlarmPageError = null
    store.selectorAlarmPageLoading = false
  }
  await loadSelectorPage(store, 0, store.selectorQuery.limit)
}

/** True only for a forward-moving range with the same elapsed duration. */
function isEquivalentRollingRange(
  previousStartIso: string,
  previousStopIso: string,
  nextStartIso: string,
  nextStopIso: string,
): boolean {
  const previousStart = Date.parse(previousStartIso)
  const previousStop = Date.parse(previousStopIso)
  const nextStart = Date.parse(nextStartIso)
  const nextStop = Date.parse(nextStopIso)
  if (![previousStart, previousStop, nextStart, nextStop].every(Number.isFinite)) return false
  return previousStart < previousStop
    && nextStart < nextStop
    && nextStart > previousStart
    && nextStop > previousStop
    && previousStop - previousStart === nextStop - nextStart
}

/** True only for a forward-moving window with the same elapsed duration. */
export function isEquivalentRollingSelectorWindow(
  store: SelectorStoreContext,
  start: string,
  stop: string,
): boolean {
  return isEquivalentRollingRange(store.selectorQuery.start, store.selectorQuery.stop, start, stop)
}

/**
 * Refresh an equivalent rolling window without unmounting selector page rows, detail or
 * identity. The retained alarm page belongs to the previous window and is cleared so it
 * is never presented as current evidence while the new window's alarm page loads.
 */
export async function refreshSelectorWindow(
  store: SelectorStoreContext,
  start: string,
  stop: string,
): Promise<void> {
  if (!isEquivalentRollingSelectorWindow(store, start, stop)) return

  const sequence = getSequences(store)
  sequence.query += 1
  sequence.page += 1
  sequence.window += 1
  sequence.detail += 1
  sequence.alarm += 1
  pageControllers.get(store)?.abort()
  pageControllers.delete(store)
  store.selectorQuery.start = start
  store.selectorQuery.stop = stop
  store.selectorPageLoading = false
  store.selectorPageError = null
  store.selectorDetailLoading = false
  store.selectorDetailError = null
  store.selectorAlarmPage = null
  store.selectorAlarmPageLoading = false
  store.selectorAlarmPageError = null

  await loadSelectorPage(store, store.selectorQuery.offset, store.selectorQuery.limit)
}

/** Fetch the exact selected key, then load its first scoped alarm page. */
export async function loadSelectorDetail(
  store: SelectorStoreContext,
  options: { awaitAlarmPage?: boolean } = {},
): Promise<void> {
  const seriesId = store.selectorSelectedSeriesId
  if (seriesId === null) return

  const sequence = getSequences(store)
  const request = ++sequence.detail
  const selectedRevision = sequence.selection
  const windowRevision = sequence.window
  store.selectorDetailLoading = true
  store.selectorDetailError = null
  const query = store.selectorQuery

  try {
    const detailParams: SelectorDetailQuery = {
      source: query.source,
      series_id: seriesId,
      start: query.start,
      stop: query.stop,
    }
    const detail = await useApi().get<SelectorDetailResponse>(
      '/api/v1/timeseries/selectors/detail',
      { ...detailParams },
    )
    if (sequence.detail !== request || sequence.selection !== selectedRevision || sequence.window !== windowRevision) {
      return
    }
    store.selectorDetail = detail
    detailWindows.set(store, { seriesId, start: query.start, stop: query.stop })
    store.selectorDetailLoading = false
    const alarmRequest = loadSelectorAlarmPage(store, 0, 100)
    if (options.awaitAlarmPage !== false) await alarmRequest
    else void alarmRequest
  } catch (error: unknown) {
    if (sequence.detail === request && sequence.selection === selectedRevision && sequence.window === windowRevision) {
      store.selectorDetailError = errorMessage(error)
    }
  } finally {
    if (sequence.detail === request && sequence.selection === selectedRevision && sequence.window === windowRevision) {
      store.selectorDetailLoading = false
    }
  }
}

/** Whether retained detail belongs to the selected identity and current window. */
export function isSelectorDetailCurrent(store: SelectorStoreContext): boolean {
  const detailWindow = detailWindows.get(store)
  return !!detailWindow
    && store.selectorSelectedSeriesId === detailWindow.seriesId
    && store.selectorDetail?.item.series_id === detailWindow.seriesId
    && store.selectorQuery.start === detailWindow.start
    && store.selectorQuery.stop === detailWindow.stop
}

/** Load one selected-key evidence page with its producer-aggregated badge. */
export async function loadSelectorAlarmPage(
  store: SelectorStoreContext,
  offset = 0,
  limit = 100,
): Promise<void> {
  const seriesId = store.selectorSelectedSeriesId
  if (seriesId === null || store.selectorDetail === null) return

  const sequence = getSequences(store)
  const request = ++sequence.alarm
  const selectedRevision = sequence.selection
  const windowRevision = sequence.window
  const scopeRevision = sequence.scope
  const query = store.selectorQuery
  const boundedLimit = Math.max(1, Math.min(500, Math.floor(limit)))
  const boundedOffset = Math.max(0, Math.floor(offset))
  store.selectorAlarmPageLoading = true
  store.selectorAlarmPageError = null
  const params: SelectorAlarmPageQuery = {
    source: query.source,
    series_id: seriesId,
    start: query.start,
    stop: query.stop,
    limit: boundedLimit,
    offset: boundedOffset,
    ...alarmGroupIdsWire(query.alarm_group_ids),
  }

  try {
    const page = await useApi().get<SelectorAlarmPageResponse>(
      '/api/v1/timeseries/selectors/alarm-page',
      { ...params },
    )
    if (
      sequence.alarm === request
      && sequence.selection === selectedRevision
      && sequence.window === windowRevision
      && sequence.scope === scopeRevision
    ) {
      if (page.items.length === 0 && boundedOffset > 0 && page.offset >= page.total) {
        await loadSelectorAlarmPage(store, 0, boundedLimit)
        return
      }
      store.selectorAlarmPage = page
    }
  } catch (error: unknown) {
    if (
      sequence.alarm === request
      && sequence.selection === selectedRevision
      && sequence.window === windowRevision
      && sequence.scope === scopeRevision
    ) {
      store.selectorAlarmPageError = errorMessage(error)
    }
  } finally {
    if (
      sequence.alarm === request
      && sequence.selection === selectedRevision
      && sequence.window === windowRevision
      && sequence.scope === scopeRevision
    ) {
      store.selectorAlarmPageLoading = false
    }
  }
}

/** Set exact selection independently of page membership; no request is made. */
export function selectSelectorSeries(store: SelectorStoreContext, seriesId: string | null): void {
  if (store.selectorSelectedSeriesId === seriesId) return
  const sequence = getSequences(store)
  sequence.selection += 1
  sequence.detail += 1
  sequence.alarm += 1
  store.selectorSelectedSeriesId = seriesId
  store.selectorDetail = null
  store.selectorDetailLoading = false
  store.selectorDetailError = null
  store.selectorAlarmPage = null
  store.selectorAlarmPageLoading = false
  store.selectorAlarmPageError = null
}

export function refreshSelectorPage(store: SelectorStoreContext): Promise<void> {
  return loadSelectorPage(store, store.selectorQuery.offset, store.selectorQuery.limit)
}
