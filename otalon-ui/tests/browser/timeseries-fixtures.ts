import type { BrowserContext, Page, Request, Route } from '@playwright/test'

export type TimeseriesSeriesKey = 'connections' | 'mac' | 'proto'

export type TimeseriesPageFixture = {
  name: string
  path: string
  table: string
  selectedRow: string
  plotGrid: string
  seriesKey: TimeseriesSeriesKey
  /** Feature the fixture serves for this page (recognized by the store, page labels and grid). */
  feature: string
}

export type TimeseriesAlarmPageRequest = {
  start: string | null
  stop: string | null
  offset: number
}

export type TimeseriesFixtureOptions = {
  /** Serve distinguishable rolling-window alarm evidence instead of the empty default page. */
  rollingAlarmEvidence?: boolean
}

export type TimeseriesFixtureController = {
  /** Number of bounds requests fulfilled successfully (all series keys). */
  readonly boundsCount: number
  /** Number of deliberate 503 bounds responses served. */
  readonly failedBoundsCount: number
  /** Successful bounds requests for one series key (defaults to the page fixture key). */
  refreshCount(key?: TimeseriesSeriesKey): number
  /** Non-GET, non-loopback, or cross-origin requests that were aborted. */
  readonly rejectedRequests: readonly string[]
  /** Same-origin API reads without an explicit fixture that were aborted. */
  readonly unhandledRequests: readonly string[]
  /** `series_id` of every selector-detail request that resolved to a fixture row, in order. */
  readonly detailRequests: readonly string[]
  /** Window and offset for each selector alarm-page read. */
  readonly alarmPageRequests: readonly TimeseriesAlarmPageRequest[]
  /** Number of alarm-page requests intercepted by the one-shot hold. */
  readonly heldAlarmPageCount: number
  /** Fails the next bounds window, including same-window transport retries. */
  failNextBounds(): void
  /** Hold the next selector alarm-page response until `releaseHeldAlarmPage`. */
  holdNextAlarmPage(): void
  releaseHeldAlarmPage(): void
}

type SourceName = 'conn' | 'mac_traffic' | 'proto_traffic'

type SelectorItem = {
  module: SourceName
  series_id: string
  timeseries_id: string
  series_display: string
  display_label: string
  presence: 'live'
  profiled: true
  has_frequency_profile: false
  state: 'normal'
  is_wildcard: false
  member_count: 1
  collapsed_port_count: null
  rule_trained: false
  source_ip: string | null
  source_mac: string | null
  destination_ip: string | null
  destination_mac: string | null
  source_label: string
  destination_label: string
  protocol: string | null
  port: string | null
  name: string
  ip: string | null
}

const ROW_COUNT = 40
const WORK_SCOPE = 'database_page'

const SOURCE_BY_KEY: Record<TimeseriesSeriesKey, SourceName> = {
  connections: 'conn',
  mac: 'mac_traffic',
  proto: 'proto_traffic',
}

const KEY_BY_SOURCE: Record<string, TimeseriesSeriesKey> = {
  conn: 'connections',
  mac_traffic: 'mac',
  proto_traffic: 'proto',
}

/**
 * One feature per surface, each present in that page's `FEATURE_LABELS`, in the
 * store's default-visible set (so it is auto-visible) and therefore rendered with
 * a real title by FeaturePlotGrid/FeaturePlot.
 */
const FEATURES_BY_PATH: Record<string, string[]> = {
  '/api/v1/timeseries/features': ['packet_count'],
  '/api/v1/timeseries/mac/features': ['out_total_packets'],
  '/api/v1/timeseries/proto/features': ['proto_total_packets'],
}

/** Offline data extent that overlaps any rolling window the fake clock produces. */
const DATA_EXTENT = {
  has_data: true,
  first_ts: '2025-02-09T00:00:00.000Z',
  last_ts: '2025-02-11T00:00:00.000Z',
}

const EVENT_STREAM_PATH = '/api/v1/events/stream'

const BOUNDS_KEY_BY_PATH: Record<string, TimeseriesSeriesKey> = {
  '/api/v1/anomalies/bounds': 'connections',
  '/api/v1/anomalies/mac/bounds': 'mac',
  '/api/v1/anomalies/proto/bounds': 'proto',
}

const INTERVAL_PATHS = new Set([
  '/api/v1/anomalies/intervals',
  '/api/v1/anomalies/mac/intervals',
  '/api/v1/anomalies/proto/intervals',
])

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', '::1'])

function buildRows(key: TimeseriesSeriesKey): SelectorItem[] {
  const rows: SelectorItem[] = []
  for (let index = 0; index < ROW_COUNT; index += 1) {
    if (key === 'connections') {
      const sourceIp = '192.0.2.10'
      const destinationIp = '192.0.2.20'
      const sourcePort = 12345 + index
      const seriesId = `02:00:00:00:00:01/02:00:00:00:00:02/0/6/${sourceIp}/${destinationIp}/${sourcePort}/502/TCP`
      rows.push({
        module: 'conn',
        series_id: seriesId,
        timeseries_id: seriesId,
        series_display: `${sourceIp}:${sourcePort} -> ${destinationIp} TCP/502`,
        display_label: `${sourceIp}:${sourcePort} -> ${destinationIp} TCP/502`,
        presence: 'live',
        profiled: true,
        has_frequency_profile: false,
        state: 'normal',
        is_wildcard: false,
        member_count: 1,
        collapsed_port_count: null,
        rule_trained: false,
        source_ip: sourceIp,
        source_mac: null,
        destination_ip: destinationIp,
        destination_mac: null,
        source_label: sourceIp,
        destination_label: destinationIp,
        protocol: 'TCP',
        port: '502',
        name: `${sourceIp}:${sourcePort} -> ${destinationIp}`,
        ip: sourceIp,
      })
    } else if (key === 'mac') {
      const mac = `02:00:00:00:00:${(index + 1).toString(16).padStart(2, '0')}`
      rows.push({
        module: 'mac_traffic',
        series_id: mac,
        timeseries_id: mac,
        series_display: mac,
        display_label: mac,
        presence: 'live',
        profiled: true,
        has_frequency_profile: false,
        state: 'normal',
        is_wildcard: false,
        member_count: 1,
        collapsed_port_count: null,
        rule_trained: false,
        source_ip: null,
        source_mac: mac,
        destination_ip: null,
        destination_mac: null,
        source_label: mac,
        destination_label: '',
        protocol: null,
        port: null,
        name: mac,
        ip: null,
      })
    } else {
      const protoId = String(36545455 + index)
      rows.push({
        module: 'proto_traffic',
        series_id: protoId,
        timeseries_id: protoId,
        series_display: protoId,
        display_label: protoId,
        presence: 'live',
        profiled: true,
        has_frequency_profile: false,
        state: 'normal',
        is_wildcard: false,
        member_count: 1,
        collapsed_port_count: null,
        rule_trained: false,
        source_ip: null,
        source_mac: null,
        destination_ip: null,
        destination_mac: null,
        source_label: protoId,
        destination_label: '',
        protocol: protoId,
        port: null,
        name: protoId,
        ip: null,
      })
    }
  }
  return rows
}

const ROWS: Record<TimeseriesSeriesKey, SelectorItem[]> = {
  connections: buildRows('connections'),
  mac: buildRows('mac'),
  proto: buildRows('proto'),
}

/** Fixture `series_id` for the zero-based row `index` of `key` (the order the selector page serves). */
export function fixtureSeriesId(key: TimeseriesSeriesKey, index: number): string {
  const row = ROWS[key][index]
  if (!row) throw new Error(`fixture has no ${key} row at index ${index}`)
  return row.series_id
}

type PageState = {
  page: Page
  fixture: TimeseriesPageFixture
  options: TimeseriesFixtureOptions
  origin: string | null
  boundsByKey: Record<TimeseriesSeriesKey, number>
  failedBounds: number
  boundsFault: null | { stop?: string }
  rejected: string[]
  unhandled: string[]
  details: string[]
  alarmPageRequests: TimeseriesAlarmPageRequest[]
  heldAlarmPageCount: number
  alarmPageHold: { promise: Promise<void>; release: () => void } | null
}

const contextPages = new WeakMap<BrowserContext, Set<PageState>>()
let latestController: TimeseriesFixtureController | null = null

function json(route: Route, body: unknown, status = 200): Promise<void> {
  return route.fulfill({
    status,
    contentType: 'application/json',
    body: JSON.stringify(body),
  })
}

function nonNegativeInt(raw: string | null, fallback: number): number {
  if (raw === null || raw.trim() === '') return fallback
  const value = Number.parseInt(raw, 10)
  return Number.isFinite(value) && value >= 0 ? value : fallback
}

function resolveKey(url: URL, fixture: TimeseriesPageFixture): TimeseriesSeriesKey {
  const source = url.searchParams.get('source')
  if (source && KEY_BY_SOURCE[source]) return KEY_BY_SOURCE[source]
  return fixture.seriesKey
}

type TimeFormat = 'iso' | 'seconds' | 'millis'

function parseInstant(raw: string | null): { ms: number; format: TimeFormat } | null {
  if (raw === null || raw.trim() === '') return null
  const text = raw.trim()
  if (/^-?\d+(\.\d+)?$/.test(text)) {
    const numeric = Number(text)
    return numeric < 1e11
      ? { ms: numeric * 1000, format: 'seconds' }
      : { ms: numeric, format: 'millis' }
  }
  const ms = Date.parse(text)
  return Number.isNaN(ms) ? null : { ms, format: 'iso' }
}

function formatInstant(ms: number, format: TimeFormat): string | number {
  if (format === 'seconds') return ms / 1000
  if (format === 'millis') return ms
  return new Date(ms).toISOString()
}

function boundsPayload(url: URL, callNumber: number) {
  const now = Date.now()
  const stop = parseInstant(url.searchParams.get('stop')) ?? { ms: now, format: 'iso' as TimeFormat }
  const start = parseInstant(url.searchParams.get('start')) ?? {
    ms: stop.ms - 60_000,
    format: stop.format,
  }
  const range = Math.max(stop.ms - start.ms, 4)
  const step = Math.min(1000, range / 4)
  const data = [0, 1, 2].map((offset) => {
    const value = 100 + callNumber * 10 + offset
    return {
      time: formatInstant(stop.ms - step * (3 - offset), stop.format),
      value,
      value_min: value - 1,
      value_max: value + 1,
      lower_bound: value - 5,
      upper_bound: value + 5,
      violation_low: false,
      violation_high: false,
    }
  })
  return { data, row_count: data.length, parameters: { bucket_seconds: 1 } }
}

function isLoopbackHost(hostname: string): boolean {
  return LOOPBACK_HOSTS.has(hostname.toLowerCase())
}

function pageForRequest(request: Request, states: Set<PageState>): PageState | null {
  try {
    const owner = request.frame().page()
    for (const state of states) {
      if (state.page === owner) return state
    }
  } catch {
    // Requests without a frame (e.g. service workers) fall through.
  }
  return states.size === 1 ? [...states][0] : null
}

function describe(request: Request): string {
  return `${request.method()} ${request.url()}`
}

async function handleRoute(route: Route, states: Set<PageState>): Promise<void> {
  const request = route.request()
  const state = pageForRequest(request, states)
  if (!state) {
    await route.abort('failed')
    return
  }

  const url = new URL(request.url())
  const path = url.pathname.length > 1 ? url.pathname.replace(/\/+$/, '') : url.pathname
  const method = request.method()

  if (method !== 'GET') {
    state.rejected.push(describe(request))
    await route.abort('failed')
    return
  }

  if (!isLoopbackHost(url.hostname) || (state.origin !== null && url.origin !== state.origin)) {
    state.rejected.push(describe(request))
    await route.abort('failed')
    return
  }

  if (!path.startsWith('/api/')) {
    if (state.origin === null) state.origin = url.origin
    await route.continue()
    return
  }

  if (path === '/api/v1/auth/me') {
    await json(route, { id: 1, username: 'fixture', role: 'viewer', must_change_password: false })
    return
  }

  if (path === '/api/v1/timeseries/selectors/page') {
    const key = resolveKey(url, state.fixture)
    const rows = ROWS[key]
    const limit = nonNegativeInt(url.searchParams.get('limit'), rows.length)
    const offset = nonNegativeInt(url.searchParams.get('offset'), 0)
    const items = rows.slice(offset, offset + limit)
    await json(route, {
      items,
      total: rows.length,
      limit,
      offset,
      has_more: offset + items.length < rows.length,
      source: SOURCE_BY_KEY[key],
      start: url.searchParams.get('start'),
      stop: url.searchParams.get('stop'),
      silent_profiled_total: 0,
      work_scope: WORK_SCOPE,
    })
    return
  }

  if (path === '/api/v1/timeseries/selectors/detail') {
    const key = resolveKey(url, state.fixture)
    const seriesId = url.searchParams.get('series_id')
    const item = ROWS[key].find((row) => row.series_id === seriesId)
    if (!item) {
      await json(route, { detail: 'Series not found' }, 404)
      return
    }
    state.details.push(item.series_id)
    await json(route, { item, work_scope: WORK_SCOPE })
    return
  }

  if (path === '/api/v1/timeseries/selectors/alarm-page') {
    const limit = nonNegativeInt(url.searchParams.get('limit'), 0)
    const offset = nonNegativeInt(url.searchParams.get('offset'), 0)
    const requestWindow = {
      start: url.searchParams.get('start'),
      stop: url.searchParams.get('stop'),
      offset,
    }
    state.alarmPageRequests.push(requestWindow)
    const firstWindow = state.alarmPageRequests[0]
    const isW2 = requestWindow.start !== firstWindow.start || requestWindow.stop !== firstWindow.stop
    if (state.options.rollingAlarmEvidence && isW2) {
      const hold = state.alarmPageHold
      if (hold) {
        state.heldAlarmPageCount += 1
        await hold.promise
      }
      const total = 207
      await json(route, {
        items: [{
          group_id: 'fixture-w2',
          evidence_id: 'fixture-w2-evidence',
          features: [state.fixture.feature],
          rhythm_anomaly: true,
        }],
        total,
        limit,
        offset,
        has_more: offset + limit < total,
        badge: { features: [state.fixture.feature], state: 'anomaly' },
      })
      return
    }
    if (state.options.rollingAlarmEvidence) {
      const total = 102
      await json(route, {
        items: [{
          group_id: 'fixture-w1',
          evidence_id: 'fixture-w1-evidence',
          features: [state.fixture.feature],
          rhythm_anomaly: false,
        }],
        total,
        limit,
        offset,
        has_more: offset + limit < total,
        badge: { features: [state.fixture.feature], state: 'normal' },
      })
      return
    }
    await json(route, {
      items: [],
      total: 0,
      limit,
      offset,
      has_more: false,
      badge: { features: [], state: null },
    })
    return
  }

  const features = FEATURES_BY_PATH[path]
  if (features) {
    await json(route, { features })
    return
  }

  // Ancillary reads issued by the shared layout/toolbar/page. Each is answered
  // with a narrow, explicit, client-shaped synthetic payload; nothing else is
  // implicitly accepted (unknown routes still fall through to `unhandled`).
  if (path === '/api/v1/timeseries/data-extent') {
    await json(route, DATA_EXTENT)
    return
  }

  if (path === '/api/v1/anomalies/groups') {
    await json(route, { data: [], row_count: 0, parameters: {} })
    return
  }

  if (path === '/api/chat/session') {
    await json(route, { session_id: url.searchParams.get('session_id') ?? 'fixture-session', messages: [] })
    return
  }

  if (path === '/api/v1/operations/jobs') {
    await json(route, { items: [], total: 0 })
    return
  }

  if (path === '/api/v1/status/health') {
    await json(route, {
      services: [],
      overall_status: 'healthy',
      active_incidents: [],
      recent_incidents: [],
      unacknowledged_incidents: [],
    })
    return
  }

  if (path === '/api/v1/dashboard/tour') {
    // Completed: keeps the onboarding dialog from covering the page under test.
    await json(route, { completed: true })
    return
  }

  if (path === '/api/v1/frequency/profile') {
    // The frequency store degrades quietly on failure; no profile is a valid state.
    await json(route, { detail: 'No frequency profile in fixture' }, 404)
    return
  }

  if (path === EVENT_STREAM_PATH) {
    // Defensive only: the init-script EventSource stub normally prevents this request.
    // Zero-length stream with a one hour retry hint, so no reconnect storm can follow.
    await route.fulfill({
      status: 200,
      headers: { 'cache-control': 'no-cache' },
      contentType: 'text/event-stream',
      body: 'retry: 3600000\n\n',
    })
    return
  }

  const boundsKey = BOUNDS_KEY_BY_PATH[path]
  if (boundsKey) {
    if (state.boundsFault) {
      const stop = url.searchParams.get('stop')
      if (stop === null) {
        state.unhandled.push(describe(request))
        await route.abort('failed')
        return
      }
      state.boundsFault.stop ??= stop
      if (state.boundsFault.stop === stop) {
        state.failedBounds += 1
        await json(route, { detail: 'Fixture bounds failure' }, 503)
        return
      }
      state.boundsFault = null
    }
    state.boundsByKey[boundsKey] += 1
    await json(route, boundsPayload(url, state.boundsByKey[boundsKey]))
    return
  }

  if (INTERVAL_PATHS.has(path)) {
    await json(route, { data: [], row_count: 0, parameters: {} })
    return
  }

  state.unhandled.push(describe(request))
  await route.abort('failed')
}

async function install(
  page: Page,
  fixture: TimeseriesPageFixture,
  options: TimeseriesFixtureOptions = {},
): Promise<TimeseriesFixtureController> {
  const state: PageState = {
    page,
    fixture,
    options,
    origin: null,
    boundsByKey: { connections: 0, mac: 0, proto: 0 },
    failedBounds: 0,
    boundsFault: null,
    rejected: [],
    unhandled: [],
    details: [],
    alarmPageRequests: [],
    heldAlarmPageCount: 0,
    alarmPageHold: null,
  }

  await page.addInitScript(() => {
    try {
      window.localStorage.setItem('app:pollingIntervalMs', '5000')
    } catch {
      // Opaque origins (about:blank) do not expose localStorage.
    }
  })

  // Test-local EventSource stub for the broadcast stream only: it never connects,
  // so no network request (live or fixture) is made for it. Any other EventSource
  // still reaches the real constructor and the route handler (and is recorded).
  await page.addInitScript(() => {
    const target = window as unknown as { EventSource?: typeof EventSource }
    const Native = target.EventSource
    if (!Native) return
    const isBroadcastStream = (input: unknown): boolean => {
      try {
        return new URL(String(input), window.location.href).pathname === '/api/v1/events/stream'
      } catch {
        return false
      }
    }
    class InertEventSource extends EventTarget {
      static readonly CONNECTING = 0
      static readonly OPEN = 1
      static readonly CLOSED = 2
      readonly url: string
      readonly withCredentials: boolean
      readyState = 0
      onopen: ((event: Event) => void) | null = null
      onmessage: ((event: MessageEvent) => void) | null = null
      onerror: ((event: Event) => void) | null = null
      constructor(url: string | URL, init?: EventSourceInit) {
        super()
        this.url = String(url)
        this.withCredentials = Boolean(init?.withCredentials)
      }
      close(): void {
        this.readyState = 2
      }
    }
    target.EventSource = new Proxy(Native, {
      construct(ctor, args, newTarget) {
        if (isBroadcastStream(args[0])) {
          return new InertEventSource(args[0] as string, args[1] as EventSourceInit | undefined)
        }
        return Reflect.construct(ctor, args, newTarget)
      },
    })
  })

  const context = page.context()
  let states = contextPages.get(context)
  if (!states) {
    const registered = new Set<PageState>()
    states = registered
    contextPages.set(context, registered)
    await context.route('**/*', (route) => handleRoute(route, registered))
  }
  states.add(state)
  const registeredStates = states
  page.once('close', () => {
    state.alarmPageHold?.release()
    registeredStates.delete(state)
  })

  const controller: TimeseriesFixtureController = {
    get boundsCount() {
      return state.boundsByKey.connections + state.boundsByKey.mac + state.boundsByKey.proto
    },
    get failedBoundsCount() {
      return state.failedBounds
    },
    refreshCount(key: TimeseriesSeriesKey = fixture.seriesKey) {
      return state.boundsByKey[key]
    },
    get rejectedRequests() {
      return state.rejected
    },
    get unhandledRequests() {
      return state.unhandled
    },
    get detailRequests() {
      return state.details
    },
    get alarmPageRequests() {
      return state.alarmPageRequests
    },
    get heldAlarmPageCount() {
      return state.heldAlarmPageCount
    },
    failNextBounds() {
      state.boundsFault = {}
    },
    holdNextAlarmPage() {
      let release = (): void => {}
      const promise = new Promise<void>((resolve) => {
        release = resolve
      })
      state.alarmPageHold = { promise, release }
    },
    releaseHeldAlarmPage() {
      state.alarmPageHold?.release()
      state.alarmPageHold = null
    },
  }
  latestController = controller
  return controller
}

export const installTimeseriesFixtures = Object.assign(install, {
  /** Successful bounds count for `key` on the most recently installed page controller. */
  refreshCount(key: TimeseriesSeriesKey): number {
    return latestController ? latestController.refreshCount(key) : 0
  },
})
