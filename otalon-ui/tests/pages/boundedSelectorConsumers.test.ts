import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises } from '@vue/test-utils'
import { nextTick } from 'vue'
import { createPinia, setActivePinia } from 'pinia'

import ConnectionsPage from '~/pages/connections.vue'
import MacTimeseriesPage from '~/pages/mac-timeseries.vue'
import ProtoTimeseriesPage from '~/pages/proto-timeseries.vue'
import ConnectionSelectorTable from '~/components/connection/ConnectionSelectorTable.vue'
import MacSelectorTable from '~/components/mac/MacSelectorTable.vue'
import ProtoSelectorTable from '~/components/proto/ProtoSelectorTable.vue'
import ConnectionRhythmLane from '~/components/connection/RhythmLane.vue'
import SharedPanelSubjectHeading from '~/components/shared/PanelSubjectHeading.vue'
import { useConnectionsStore } from '~/stores/connectionsStore'
import { useMacSourcesStore } from '~/stores/macSourcesStore'
import { useProtoSourcesStore } from '~/stores/protoSourcesStore'
import { useAlarmsStore } from '~/stores/alarmsStore'
import { useAppStore } from '~/stores/appStore'
import { selectorConnection, selectorMac, selectorProto } from '~/utils/selector-consumer'
import { mountWithPlugins } from '../helpers/mount'

const SERIES_ID = '02:00:00:00:00:01/02:00:00:00:00:02/0/6/192.0.2.1/192.0.2.2/1000/502/Ethernet:IP:TCP'
const MAC_ID = '02:00:00:00:00:01'
const PROTO_ID = 'Ethernet:IP:TCP'

function item(module: 'conn' | 'mac_traffic' | 'proto_traffic', seriesId: string) {
  return {
    module,
    series_id: seriesId,
    timeseries_id: module === 'proto_traffic' ? seriesId : seriesId,
    series_display: module === 'proto_traffic' ? 'TCP' : null,
    display_label: 'Synthetic selector fixture',
    presence: 'live' as const,
    profiled: true,
    has_frequency_profile: false,
    state: 'anomaly' as const,
    is_wildcard: false,
    member_count: 1,
    collapsed_port_count: null,
    rule_trained: true,
    source_ip: '192.0.2.1',
    source_mac: MAC_ID,
    destination_ip: '192.0.2.2',
    destination_mac: '02:00:00:00:00:02',
    source_label: 'Synthetic source',
    destination_label: 'Synthetic destination',
    protocol: module === 'proto_traffic' ? seriesId : 'Ethernet:IP:TCP',
    port: '1000 -> 502',
    name: 'Synthetic device',
    ip: '192.0.2.1',
  }
}

function page(module: 'conn' | 'mac_traffic' | 'proto_traffic', seriesId: string, offset = 0) {
  return {
    items: offset === 0 ? [item(module, seriesId)] : [],
    total: 731,
    limit: 50,
    offset,
    has_more: true,
    source: module,
    start: '2026-12-01T00:00:00Z',
    stop: '2026-12-02T00:00:00Z',
    silent_profiled_total: 7,
    work_scope: 'global_grouping_scan',
  }
}

const realComponents = {
  ConnectionSelectorTable,
  MacSelectorTable,
  ProtoSelectorTable,
  ConnectionRhythmLane,
  SharedPanelSubjectHeading,
  ConnectionFeaturePlotGrid: { template: '<div class="feature-plot-grid" />' },
  MacFeaturePlotGrid: { template: '<div class="feature-plot-grid" />' },
  ProtoFeaturePlotGrid: { template: '<div class="feature-plot-grid" />' },
  SharedTimeToolbarRow: { template: '<div><slot /><button @click="$emit(\'update\')">update</button></div>', emits: ['update'] },
  SharedErrorBanner: { template: '<div class="error-banner"><button @click="$emit(\'retry\')">retry</button></div>', emits: ['retry', 'dismiss'], props: ['message'] },
  'q-splitter': { template: '<div><slot name="before" /><slot name="after" /></div>' },
}

function fixtureFetch() {
  const calls: Array<{ url: string; options?: { method?: string; params?: Record<string, unknown> } }> = []
  const fetchMock = vi.fn((url: string, options?: { method?: string; params?: Record<string, unknown> }) => {
    calls.push({ url, options })
    if (url.endsWith('/selectors/page')) {
      const source = String(options?.params?.source) as 'conn' | 'mac_traffic' | 'proto_traffic'
      const id = source === 'conn' ? SERIES_ID : source === 'mac_traffic' ? MAC_ID : PROTO_ID
      return Promise.resolve(page(source, id, Number(options?.params?.offset ?? 0)))
    }
    if (url.endsWith('/timeseries/ids') || url.endsWith('/timeseries/mac/ids') || url.endsWith('/timeseries/proto/ids')) {
      return Promise.resolve({ data: [] })
    }
    if (url.endsWith('/selectors/detail')) {
      const source = String(options?.params?.source) as 'conn' | 'mac_traffic' | 'proto_traffic'
      return Promise.resolve({ item: item(source, String(options?.params?.series_id)), work_scope: 'global_grouping_scan' })
    }
    if (url.endsWith('/selectors/alarm-page')) {
      return Promise.resolve({
        items: [{ group_id: 'synthetic-1', module: 'conn', start_timestamp: '2026-12-01T00:00:00Z', end_timestamp: null, primary_type: 'Synthetic', matching_series_id: String(options?.params?.series_id), features: ['packet_count'], state: 'BoundViolation', rhythm_anomaly: true }],
        total: 201,
        limit: Number(options?.params?.limit ?? 100),
        offset: Number(options?.params?.offset ?? 0),
        has_more: true,
        badge: { features: ['packet_count', 'total_volume'], state: 'BoundViolation' },
      })
    }
    if (url.includes('/anomalies/groups')) return Promise.resolve({ data: [], row_count: 0 })
    if (url.endsWith('/features')) return Promise.resolve({ features: ['packet_count', 'total_volume', 'out_total_packets', 'proto_total_packets'] })
    if (url.includes('/frequency/profile')) return Promise.resolve({ module: options?.params?.module, series_id: options?.params?.uci, has_profile: false })
    if (url.endsWith('/bounds') || url.endsWith('/intervals')) return Promise.resolve({ data: [], row_count: 0, parameters: {} })
    return Promise.resolve({ data: [], row_count: 0 })
  })
  vi.stubGlobal('$fetch', fetchMock)
  return { calls, fetchMock }
}

beforeEach(() => {
  const fixture = fixtureFetch()
  expect(fixture.fetchMock).toBeDefined()
  vi.stubGlobal('usePolling', vi.fn())
})

afterEach(() => vi.unstubAllGlobals())

async function mountPage(component: typeof ConnectionsPage | typeof MacTimeseriesPage | typeof ProtoTimeseriesPage) {
  const wrapper = mountWithPlugins(component, { global: { stubs: realComponents } })
  await flushPromises()
  await nextTick()
  await flushPromises()
  return wrapper
}

describe('bounded selector consumer pages', () => {
  it('mounts Connections with the literal dictionary envelope and server total', async () => {
    const wrapper = await mountPage(ConnectionsPage)
    const store = useConnectionsStore()
    expect(store.selectorPage?.total).toBe(731)
    expect(store.selectorQuery.limit).toBe(50)
    expect(store.selectorPage?.items[0]?.source_label).toBe('Synthetic source')
    expect(vi.mocked($fetch).mock.calls.some(([url]) => String(url).includes('/timeseries/ids'))).toBe(false)
    expect(vi.mocked($fetch).mock.calls.some(([, options]) => (options as { method?: string } | undefined)?.method === 'POST')).toBe(false)
    wrapper.unmount()
  })

  it('mounts Assets from selector rows and never requests inventory or profiles', async () => {
    const wrapper = await mountPage(MacTimeseriesPage)
    const store = useMacSourcesStore()
    expect(store.selectorPage?.items[0]?.series_id).toBe(MAC_ID)
    expect(store.selectorPage?.silent_profiled_total).toBe(7)
    expect(vi.mocked($fetch).mock.calls.some(([url]) => String(url).includes('/frequency/profiles'))).toBe(false)
    expect(vi.mocked($fetch).mock.calls.some(([url]) => String(url).includes('/topology/devices'))).toBe(false)
    wrapper.unmount()
  })

  it('mounts Protocols retaining the producer ID and plotting identity', async () => {
    const wrapper = await mountPage(ProtoTimeseriesPage)
    const store = useProtoSourcesStore()
    expect(store.selectorPage?.items[0]?.series_id).toBe(PROTO_ID)
    expect(store.selectorDetail?.item.timeseries_id).toBe(PROTO_ID)
    expect(vi.mocked($fetch).mock.calls.some(([url]) => String(url).includes('/timeseries/proto/ids'))).toBe(false)
    wrapper.unmount()
  })

  it('bounds mounted table rows and prevents pending selected keys from first-row replacement', async () => {
    const wrapper = mountWithPlugins(ConnectionSelectorTable, {
      props: {
        connections: [], serverMode: true, totalRows: 900, offset: 0, pageSize: 50, selectedKey: 'pending-exact-id',
      },
    })
    await nextTick()
    expect(wrapper.findAll('tbody tr')).toHaveLength(0)
    expect(wrapper.text()).toContain('pending-exact-id')
    expect(wrapper.props('pageSize')).toBe(50)
    wrapper.unmount()
  })
})

// Parent-owned narrow mounted checkpoint after two zero-artifact reasoning stalls.
// Existing four tests and fixtures above remain unchanged.

type CheckpointSource = 'conn' | 'mac_traffic' | 'proto_traffic'
type CheckpointParams = Record<string, unknown>
const checkpointLanes = [
  { source: 'conn' as const, component: ConnectionsPage, table: ConnectionSelectorTable, key: 'uci', id: SERIES_ID, store: useConnectionsStore },
  { source: 'mac_traffic' as const, component: MacTimeseriesPage, table: MacSelectorTable, key: 'mac', id: MAC_ID, store: useMacSourcesStore },
  { source: 'proto_traffic' as const, component: ProtoTimeseriesPage, table: ProtoSelectorTable, key: 'proto', id: PROTO_ID, store: useProtoSourcesStore },
]

function checkpointId(source: CheckpointSource, index: number): string {
  if (source === 'conn') return SERIES_ID.replace('/1000/502/', `/${1000 + index}/502/`)
  if (source === 'mac_traffic') return `02:00:00:00:${Math.floor(index / 256).toString(16).padStart(2, '0')}:${(index % 256).toString(16).padStart(2, '0')}`
  return `Ethernet:IP:TCP:Fixture${index}`
}

function checkpointRow(source: CheckpointSource, index: number) {
  return { ...item(source, checkpointId(source, index)), name: `Device ${index}`, display_label: `Fixture ${index}`, source_label: `Source ${index}`, protocol: source === 'proto_traffic' ? `Protocol ${index}` : 'Ethernet:IP:TCP', presence: index === 8 ? 'silent' as const : 'live' as const }
}

function checkpointGroup(id: string) {
  return { id, module: 'conn', primary_type: 'BoundViolation', start_timestamp: '2026-12-01T00:00:00Z', end_timestamp: null, series_ids: [SERIES_ID], protocols: ['Ethernet:IP:TCP'], features: ['first', 'shared'], state: 'BoundViolation' }
}

function checkpointFetch() {
  const calls: Array<{ url: string; params: CheckpointParams; method: string }> = []
  const failures = new Map<string, string>()
  // Optional per-test response seams; an empty map leaves every original
  // producer payload and call-recording behavior unchanged.
  const interceptors = new Map<string, (params: CheckpointParams) => unknown>()
  const first50 = Array.from({ length: 50 }, (_, index) => checkpointGroup(`group-${index}`))
  vi.stubGlobal('$fetch', vi.fn((url: string, options?: { method?: string; params?: CheckpointParams }) => {
    const params = { ...(options?.params ?? {}) }
    calls.push({ url, params, method: options?.method ?? 'GET' })
    for (const [suffix, respond] of interceptors) {
      if (url.endsWith(suffix)) return Promise.resolve().then(() => respond(params))
    }
    for (const [suffix, message] of failures) {
      if (url.endsWith(suffix)) return Promise.reject(new Error(message))
    }
    if (url === '/api/v1/anomalies/groups') return Promise.resolve({ data: first50, row_count: 731, parameters: {} })
    if (url.startsWith('/api/v1/anomalies/groups/')) return Promise.resolve(checkpointGroup(decodeURIComponent(url.split('/').at(-1) ?? '')))
    const source = String(params.source) as CheckpointSource
    if (url.endsWith('/selectors/page')) {
      const query = String(params.q ?? params.source_q ?? '')
      const rows = query === 'off-page-700' ? [checkpointRow(source, 700)] : Array.from({ length: 731 }, (_, index) => checkpointRow(source, index))
      const offset = Number(params.offset ?? 0)
      const limit = Number(params.limit ?? 50)
      return Promise.resolve({ items: rows.slice(offset, offset + limit), total: rows.length, offset, limit, has_more: offset + limit < rows.length, source, start: params.start, stop: params.stop, silent_profiled_total: 7, work_scope: 'global_grouping_scan' })
    }
    if (url.endsWith('/selectors/detail')) return Promise.resolve({ item: { ...item(source, String(params.series_id)), display_label: 'Exact selected fixture' }, work_scope: 'global_grouping_scan' })
    if (url.endsWith('/selectors/alarm-page')) {
      const offset = Number(params.offset ?? 0)
      const limit = Number(params.limit ?? 100)
      return Promise.resolve({ items: Array.from({ length: Math.min(limit, 201 - offset) }, (_, index) => ({ group_id: `group-${offset + index}`, module: source, start_timestamp: '2026-12-01T00:00:00Z', end_timestamp: null, primary_type: 'BoundViolation', matching_series_id: 'different-port-collapse-member', features: ['first', 'shared'], state: 'NoBounds', rhythm_anomaly: false })), total: 201, offset, limit, has_more: offset + limit < 201, badge: { features: ['first', 'shared', 'last'], state: 'NoBounds' } })
    }
    if (url.endsWith('/features')) return Promise.resolve({ features: ['packet_count', 'out_total_packets', 'proto_total_packets'] })
    if (url.includes('/frequency/profile')) return Promise.resolve({ module: params.module, series_id: params.uci, has_profile: false })
    return Promise.resolve({ data: [], row_count: 0, parameters: {} })
  }))
  return { calls, failures, first50, interceptors }
}

async function checkpointSettle() {
  await flushPromises()
  await nextTick()
  await flushPromises()
}

async function checkpointMount(lane: typeof checkpointLanes[number], query: Record<string, string> = {}, configure?: (fixture: ReturnType<typeof checkpointFetch>) => void) {
  const pinia = createPinia()
  setActivePinia(pinia)
  const app = useAppStore(pinia)
  app.liveMode = false
  app.setTimeRange('2026-12-01T00:00:00Z', '2026-12-02T00:00:00Z')
  vi.stubGlobal('useRoute', () => ({ path: '/', meta: {}, query, params: {} }))
  vi.stubGlobal('usePolling', vi.fn())
  const fixture = checkpointFetch()
  configure?.(fixture)
  const wrapper = mountWithPlugins(lane.component, { global: { plugins: [pinia], stubs: {
    ...realComponents,
    SharedTimeToolbarRow: { name: 'SharedTimeToolbarRow', template: '<div><slot /><button class="checkpoint-refresh" @click="$emit(\'refresh\')">Refresh</button><button class="checkpoint-window" @click="$emit(\'update\')">Window</button></div>', emits: ['refresh', 'update'] },
    SharedErrorBanner: { template: '<div v-if="message" class="checkpoint-error">{{ message }}<button @click="$emit(\'retry\')">Retry</button></div>', props: ['message'], emits: ['retry', 'dismiss'] },
  } } })
  const store = lane.store(pinia)
  await checkpointSettle()
  return { ...fixture, pinia, app, wrapper, store }
}

function checkpointMapped(source: CheckpointSource, index: number) {
  const row = checkpointRow(source, index)
  return source === 'conn' ? selectorConnection(row) : source === 'mac_traffic' ? selectorMac(row) : selectorProto(row)
}

describe.each(checkpointLanes)('required mounted $source checkpoint', (lane) => {
  it('renders only the bounded producer page with truthful global totals and accepted page sizes', async () => {
    const ctx = await checkpointMount(lane)
    try {
      const table = ctx.wrapper.findComponent(lane.table)
      expect(ctx.store.selectorPage?.total).toBe(731)
      expect(ctx.wrapper.findAll('tbody tr')).toHaveLength(50)
      expect(ctx.store.selectorSelectedSeriesId).toBe(checkpointId(lane.source, 0))
      for (const limit of [25, 50, 100, 250]) {
        table.vm.$emit('page-request', { offset: limit, limit, sortBy: 'identity', descending: false })
        await checkpointSettle()
        expect(ctx.store.selectorQuery.offset).toBe(limit)
        expect(ctx.store.selectorQuery.limit).toBe(limit)
        expect(ctx.store.selectorPage?.total).toBe(731)
        expect(ctx.wrapper.findAll('tbody tr')).toHaveLength(limit)
        expect(ctx.store.selectorSelectedSeriesId).toBe(checkpointId(lane.source, 0))
      }
      expect(ctx.calls.filter((call) => call.url.endsWith('/selectors/page')).at(-1)?.params).toMatchObject({ offset: 250, limit: 250 })
      expect(ctx.calls.some((call) => call.method !== 'GET' || /\/timeseries\/(?:mac\/|proto\/)?ids$|\/topology\/devices|\/frequency\/profiles|\/affected/.test(call.url))).toBe(false)
    } finally { ctx.wrapper.unmount() }
  })

  it('forwards an off-page global search and server sort instead of filtering the current rows', async () => {
    const ctx = await checkpointMount(lane)
    try {
      const table = ctx.wrapper.findComponent(lane.table)
      table.vm.$emit('query-change', lane.source === 'conn' ? { source_q: 'off-page-700' } : { q: 'off-page-700' })
      await checkpointSettle()
      expect(ctx.store.selectorPage?.items.map((row) => row.series_id)).toEqual([checkpointId(lane.source, 700)])
      expect(ctx.store.selectorPage?.total).toBe(1)
      expect(ctx.wrapper.findAll('tbody tr')).toHaveLength(1)
      table.vm.$emit('page-request', { offset: 0, limit: 25, sortBy: 'state', descending: true })
      await checkpointSettle()
      expect(ctx.calls.filter((call) => call.url.endsWith('/selectors/page')).at(-1)?.params).toMatchObject({ sort: 'state', direction: 'desc', limit: 25 })
    } finally { ctx.wrapper.unmount() }
  })

  it('retains a deep-linked off-page exact selection without first-row replacement and honors null deselect', async () => {
    const selected = checkpointId(lane.source, 700)
    const ctx = await checkpointMount(lane, { [lane.key]: selected })
    try {
      expect(ctx.store.selectorSelectedSeriesId).toBe(selected)
      expect(ctx.store.selectorDetail?.item.series_id).toBe(selected)
      const table = ctx.wrapper.findComponent(lane.table)
      table.vm.$emit('select', null)
      await checkpointSettle()
      expect(ctx.store.selectorSelectedSeriesId).toBeNull()
      table.vm.$emit('page-request', { offset: 50, limit: 50, sortBy: 'identity', descending: false })
      await checkpointSettle()
      expect(ctx.store.selectorSelectedSeriesId).toBeNull()
      expect(ctx.store.selectorDetail).toBeNull()
    } finally { ctx.wrapper.unmount() }
  })

  it('loads explicit group51 once and preserves the first50 shared group population', async () => {
    const ctx = await checkpointMount(lane, { alarmGroup: 'group-51' })
    try {
      const alarms = useAlarmsStore(ctx.pinia)
      expect(ctx.calls.filter((call) => call.url === '/api/v1/anomalies/groups/group-51')).toHaveLength(1)
      expect(ctx.store.selectorQuery.alarm_group_ids).toEqual([...ctx.first50.map((group) => group.id), 'group-51'])
      expect(alarms.groups.map((group) => group.id)).toEqual(ctx.first50.map((group) => group.id))
      expect(alarms.totalRowCount).toBe(731)
      expect(alarms.hasMore).toBe(true)
      expect(ctx.wrapper.find('select').findAll('option').some((option) => option.attributes('value') === 'group-51')).toBe(true)
    } finally { ctx.wrapper.unmount() }
  })

  it('preserves full ordered badge and detail on the first selected alarm page without pagination controls', async () => {
    const ctx = await checkpointMount(lane)
    try {
      const selected = ctx.store.selectorSelectedSeriesId
      const details = ctx.calls.filter((call) => call.url.endsWith('/selectors/detail')).length
      const alarmReads = ctx.calls.filter((call) => call.url.endsWith('/selectors/alarm-page')).length
      // The Next alarms control was intentionally removed; the first page is final.
      expect(ctx.wrapper.findAll('button').some((entry) => /alarms/i.test(entry.text()))).toBe(false)
      await checkpointSettle()
      expect(ctx.store.selectorAlarmPage?.offset).toBe(0)
      expect(ctx.store.selectorAlarmPage?.items).toHaveLength(100)
      expect(ctx.store.selectorAlarmPage?.badge).toEqual({ features: ['first', 'shared', 'last'], state: 'NoBounds' })
      expect(ctx.store.selectorDetail?.item.series_id).toBe(selected)
      expect(ctx.calls.filter((call) => call.url.endsWith('/selectors/detail'))).toHaveLength(details)
      expect(ctx.calls.filter((call) => call.url.endsWith('/selectors/alarm-page'))).toHaveLength(alarmReads)
      expect(ctx.wrapper.findComponent(SharedPanelSubjectHeading).props('affectedFeatures')).toEqual(['first', 'shared', 'last'])
    } finally { ctx.wrapper.unmount() }
  })

  it('repeated Refresh retains current page and does not duplicate same-ID detail or alarm requests', async () => {
    const ctx = await checkpointMount(lane)
    try {
      const table = ctx.wrapper.findComponent(lane.table)
      table.vm.$emit('page-request', { offset: 50, limit: 50, sortBy: 'identity', descending: false })
      await checkpointSettle()
      const selected = ctx.store.selectorSelectedSeriesId
      const details = ctx.calls.filter((call) => call.url.endsWith('/selectors/detail')).length
      const alarms = ctx.calls.filter((call) => call.url.endsWith('/selectors/alarm-page')).length
      await ctx.wrapper.find('.checkpoint-refresh').trigger('click')
      await checkpointSettle()
      expect(ctx.store.selectorQuery.offset).toBe(50)
      expect(ctx.store.selectorSelectedSeriesId).toBe(selected)
      expect(ctx.calls.filter((call) => call.url.endsWith('/selectors/detail'))).toHaveLength(details)
      expect(ctx.calls.filter((call) => call.url.endsWith('/selectors/alarm-page'))).toHaveLength(alarms)
      table.vm.$emit('select', checkpointMapped(lane.source, 0))
      await checkpointSettle()
      expect(ctx.calls.filter((call) => call.url.endsWith('/selectors/detail'))).toHaveLength(details)
    } finally { ctx.wrapper.unmount() }
  })

  it('shows exact page errors and retries the current bounded offset without legacy fallback', async () => {
    const ctx = await checkpointMount(lane)
    try {
      ctx.failures.set('/selectors/page', 'checkpoint-page-error')
      ctx.wrapper.findComponent(lane.table).vm.$emit('page-request', { offset: 50, limit: 50, sortBy: 'identity', descending: false })
      await checkpointSettle()
      expect(ctx.wrapper.find('.checkpoint-error').text()).toContain('checkpoint-page-error')
      ctx.failures.clear()
      await ctx.wrapper.find('.checkpoint-error button').trigger('click')
      await checkpointSettle()
      expect(ctx.store.selectorQuery.offset).toBe(50)
      expect(ctx.store.selectorPage?.offset).toBe(50)
      expect(ctx.store.selectorPageError).toBeNull()
      expect(ctx.calls.some((call) => /\/timeseries\/(?:mac\/|proto\/)?ids$/.test(call.url))).toBe(false)
    } finally { ctx.wrapper.unmount() }
  })

  it('debounces the real table search input by 250ms and ignores an unchanged query', async () => {
    const ctx = await checkpointMount(lane)
    vi.useFakeTimers()
    try {
      const pageCalls = () => ctx.calls.filter((call) => call.url.endsWith('/selectors/page'))
      const before = pageCalls().length
      const input = ctx.wrapper.findComponent(lane.table).find('input')
      await input.setValue('off-page-700')
      await vi.advanceTimersByTimeAsync(249)
      await flushPromises()
      expect(pageCalls()).toHaveLength(before)
      await vi.advanceTimersByTimeAsync(1)
      await flushPromises()
      expect(pageCalls()).toHaveLength(before + 1)
      expect(pageCalls().at(-1)?.params).toMatchObject({ [lane.source === 'conn' ? 'source_q' : 'q']: 'off-page-700', offset: 0 })
      await input.setValue('off-page-700')
      await vi.advanceTimersByTimeAsync(500)
      await flushPromises()
      expect(pageCalls()).toHaveLength(before + 1)
    } finally {
      vi.useRealTimers()
      ctx.wrapper.unmount()
    }
  })

  it('keeps the exact selected key with a visible error when detail fails and restores it on retry', async () => {
    const ctx = await checkpointMount(lane)
    try {
      const target = checkpointId(lane.source, 3)
      const plotCalls = () => ctx.calls.filter((call) => /\/anomalies\/(?:mac\/|proto\/)?(?:bounds|intervals)$|\/frequency\/profile$/.test(call.url))
      const plotsBefore = plotCalls().length
      ctx.failures.set('/selectors/detail', 'checkpoint-detail-error')
      ctx.wrapper.findComponent(lane.table).vm.$emit('select', checkpointMapped(lane.source, 3))
      await checkpointSettle()
      expect(ctx.store.selectorSelectedSeriesId).toBe(target)
      expect(ctx.store.selectorDetail?.item.series_id).not.toBe(target)
      expect(ctx.wrapper.find('.checkpoint-error').text()).toContain('checkpoint-detail-error')
      // The page intentionally retains an empty grid shell. No failed-detail
      // continuation may start plotting or cadence requests for the new key.
      expect(plotCalls()).toHaveLength(plotsBefore)
      ctx.failures.clear()
      await ctx.wrapper.find('.checkpoint-error button').trigger('click')
      await checkpointSettle()
      expect(ctx.store.selectorSelectedSeriesId).toBe(target)
      expect(ctx.store.selectorDetail?.item.series_id).toBe(target)
      expect(ctx.store.selectorQuery.offset).toBe(0)
      expect(plotCalls().length).toBeGreaterThan(plotsBefore)
    } finally { ctx.wrapper.unmount() }
  })

  it('keeps the newer detail authoritative when an older detail response resolves late', async () => {
    const ctx = await checkpointMount(lane)
    try {
      const older = checkpointId(lane.source, 2)
      const newer = checkpointId(lane.source, 3)
      const fetchMock = vi.mocked($fetch) as unknown as { getMockImplementation(): (url: string, options?: { params?: CheckpointParams }) => Promise<unknown> }
      const base = fetchMock.getMockImplementation()
      let releaseOlder: () => void = () => {}
      vi.stubGlobal('$fetch', vi.fn((url: string, options?: { params?: CheckpointParams }) => {
        if (url.endsWith('/selectors/detail') && options?.params?.series_id === older) {
          return new Promise((resolve) => { releaseOlder = () => resolve(base(url, options)) })
        }
        return base(url, options)
      }))
      const table = ctx.wrapper.findComponent(lane.table)
      table.vm.$emit('select', checkpointMapped(lane.source, 2))
      await checkpointSettle()
      table.vm.$emit('select', checkpointMapped(lane.source, 3))
      await checkpointSettle()
      releaseOlder()
      await checkpointSettle()
      expect(ctx.store.selectorSelectedSeriesId).toBe(newer)
      expect(ctx.store.selectorDetail?.item.series_id).toBe(newer)
    } finally { ctx.wrapper.unmount() }
  })

  it.each([[390], [1280]])('requires and activates Previous/Next controls at %ipx viewport within the page-size DOM bound (jsdom, native keyboard and pixels require browser)', async (width) => {
    const originalWidth = Object.getOwnPropertyDescriptor(window, 'innerWidth')
    Object.defineProperty(window, 'innerWidth', { configurable: true, value: width })
    const ctx = await checkpointMount(lane)
    try {
      const table = ctx.wrapper.findComponent(lane.table)
      const next = table.findAll('button').find((entry) => entry.text() === 'Next')
      const previous = table.findAll('button').find((entry) => entry.text() === 'Previous')
      expect(next).toBeDefined()
      expect(previous).toBeDefined()
      await next!.trigger('keydown.enter')
      // jsdom does not synthesize native button activation from a keyboard event;
      // exercise the actual click handler separately, never claim native-key proof.
      await next!.trigger('click')
      await checkpointSettle()
      expect(ctx.store.selectorQuery.offset).toBe(50)
      expect(ctx.calls.filter((call) => call.url.endsWith('/selectors/page')).at(-1)?.params).toMatchObject({ offset: 50, limit: 50 })
      expect(ctx.wrapper.findAll('tbody tr')).toHaveLength(50)
      await previous!.trigger('click')
      await checkpointSettle()
      expect(ctx.store.selectorQuery.offset).toBe(0)
      expect(ctx.wrapper.findAll('tbody tr')).toHaveLength(50)
      expect(ctx.calls.some((call) => call.url.endsWith('/selectors/page') && Number(call.params.limit) > 250)).toBe(false)
    } finally {
      ctx.wrapper.unmount()
      if (originalWidth) Object.defineProperty(window, 'innerWidth', originalWidth)
    }
  })

  it('retries a selected alarm error without another detail read or unrelated population', async () => {
    const ctx = await checkpointMount(lane)
    try {
      const selected = ctx.store.selectorSelectedSeriesId
      const detailReads = ctx.calls.filter((call) => call.url.endsWith('/selectors/detail')).length
      ctx.failures.set('/selectors/alarm-page', 'checkpoint-alarm-error')
      // No pagination button exists; induce the same failure through the store.
      await ctx.store.loadSelectorAlarmPage(0, 100)
      await checkpointSettle()
      expect(ctx.store.selectorSelectedSeriesId).toBe(selected)
      expect(ctx.wrapper.find('.checkpoint-error').text()).toContain('checkpoint-alarm-error')
      expect(ctx.store.selectorDetail?.item.series_id).toBe(selected)
      ctx.failures.clear()
      await ctx.wrapper.find('.checkpoint-error button').trigger('click')
      await checkpointSettle()
      expect(ctx.store.selectorAlarmPageError).toBeNull()
      expect(ctx.store.selectorAlarmPage?.badge).toEqual({ features: ['first', 'shared', 'last'], state: 'NoBounds' })
      expect(ctx.calls.filter((call) => call.url.endsWith('/selectors/detail'))).toHaveLength(detailReads)
      expect(ctx.calls.filter((call) => call.url.endsWith('/selectors/alarm-page')).at(-1)?.params.series_id).toBe(selected)
    } finally { ctx.wrapper.unmount() }
  })

  it('fails closed on an explicit group404 then retries its exact read without polluting shared Alarms', async () => {
    const ctx = await checkpointMount(lane, { alarmGroup: 'group-51' }, (fixture) => {
      fixture.interceptors.set('/anomalies/groups/group-51', () => { throw { status: 404, message: 'missing checkpoint group' } })
    })
    try {
      expect(ctx.wrapper.find('.checkpoint-error').text()).toContain('Alarm group group-51 was not found')
      expect(ctx.store.selectorQuery.alarm_group_ids).toEqual([])
      expect(ctx.store.selectorQuery.alarm_group_id).toBe('group-51')
      const shared = useAlarmsStore(ctx.pinia)
      expect(shared.groups.map((group) => group.id)).toEqual(ctx.first50.map((group) => group.id))
      const selected = ctx.store.selectorSelectedSeriesId
      ctx.interceptors.delete('/anomalies/groups/group-51')
      await ctx.wrapper.find('.checkpoint-error button').trigger('click')
      await checkpointSettle()
      expect(ctx.store.selectorQuery.alarm_group_ids).toEqual([...ctx.first50.map((group) => group.id), 'group-51'])
      expect(ctx.store.selectorSelectedSeriesId).toBe(selected)
      expect(shared.groups.map((group) => group.id)).toEqual(ctx.first50.map((group) => group.id))
      expect(shared.totalRowCount).toBe(731)
      expect(ctx.calls.filter((call) => call.url === '/api/v1/anomalies/groups/group-51')).toHaveLength(2)
    } finally { ctx.wrapper.unmount() }
  })

  it('preserves producer silent row order and exact off-page selection through an empty page', async () => {
    const ctx = await checkpointMount(lane)
    try {
      const selected = ctx.store.selectorSelectedSeriesId
      const rows = [checkpointRow(lane.source, 8), checkpointRow(lane.source, 3), checkpointRow(lane.source, 9)]
      ctx.interceptors.set('/selectors/page', (params) => ({ items: rows, total: 3, offset: Number(params.offset ?? 0), limit: Number(params.limit ?? 50), has_more: false, source: lane.source, start: params.start, stop: params.stop, silent_profiled_total: 1, work_scope: 'global_grouping_scan' }))
      await ctx.wrapper.find('.checkpoint-refresh').trigger('click')
      await checkpointSettle()
      expect(ctx.store.selectorPage?.items.map((row) => row.series_id)).toEqual(rows.map((row) => row.series_id))
      expect(ctx.wrapper.findAll('tbody tr')).toHaveLength(3)
      expect(ctx.store.selectorSelectedSeriesId).toBe(selected)
      ctx.interceptors.set('/selectors/page', (params) => ({ items: [], total: 0, offset: 0, limit: Number(params.limit ?? 50), has_more: false, source: lane.source, start: params.start, stop: params.stop, silent_profiled_total: 0, work_scope: 'global_grouping_scan' }))
      await ctx.wrapper.find('.checkpoint-refresh').trigger('click')
      await checkpointSettle()
      expect(ctx.wrapper.findAll('tbody tr')).toHaveLength(0)
      expect(ctx.store.selectorSelectedSeriesId).toBe(selected)
      expect(ctx.store.selectorDetail?.item.series_id).toBe(selected)
    } finally { ctx.wrapper.unmount() }
  })
})


// Parent-owned final required lifecycle and producer-identity evidence.
// Original 49 mounted cases, default fixtures and production source stay intact.
describe.each(checkpointLanes)('final deferred $source consumer continuation', (lane) => {
  it.each([
    ['detail', 'selection', 'success'], ['detail', 'selection', 'error'],
    ['detail', 'window', 'success'], ['detail', 'window', 'error'],
    ['detail', 'unmount', 'success'], ['detail', 'unmount', 'error'],
    ['alarm', 'selection', 'success'], ['alarm', 'selection', 'error'],
    ['alarm', 'window', 'success'], ['alarm', 'window', 'error'],
    ['alarm', 'unmount', 'success'], ['alarm', 'unmount', 'error'],
  ] as const)('ignores a late %s %s %s continuation before new plotting or cadence', async (endpoint, transition, outcome) => {
    const ctx = await checkpointMount(lane)
    let leftPage = false
    try {
      const older = checkpointId(lane.source, 3)
      const newer = checkpointId(lane.source, 4)
      const originalStart = ctx.store.selectorQuery.start
      let resolvePending: (value: unknown) => void = () => { throw new Error('deferred response was not requested') }
      let rejectPending: (reason: unknown) => void = () => { throw new Error('deferred response was not requested') }
      const pending = new Promise<unknown>((resolve, reject) => { resolvePending = resolve; rejectPending = reject })
      const detailResponse = (id: string) => ({ item: item(lane.source, id), work_scope: 'global_grouping_scan' })
      const alarmResponse = () => ({ items: [], total: 0, limit: 100, offset: 0, has_more: false, badge: { features: ['late-only'], state: 'NoBounds' } })
      ctx.interceptors.set(endpoint === 'detail' ? '/selectors/detail' : '/selectors/alarm-page', (params) => {
        if (params.series_id === older && params.start === originalStart) return pending
        return endpoint === 'detail' ? detailResponse(String(params.series_id)) : alarmResponse()
      })
      const plotCalls = () => ctx.calls.filter((call) => /\/anomalies\/(?:mac\/|proto\/)?(?:bounds|intervals)$|\/frequency\/profile$/.test(call.url))
      const beforePending = plotCalls().length
      const table = ctx.wrapper.findComponent(lane.table)
      table.vm.$emit('select', checkpointMapped(lane.source, 3))
      await checkpointSettle()
      expect(ctx.calls.filter((call) => call.url.endsWith(`/selectors/${endpoint === 'detail' ? 'detail' : 'alarm-page'}`)).at(-1)?.params).toMatchObject({ series_id: older, start: originalStart })
      expect(endpoint === 'detail' ? ctx.store.selectorDetailLoading : ctx.store.selectorAlarmPageLoading).toBe(true)
      const pendingReads = plotCalls().slice(beforePending)
      if (endpoint === 'detail') {
        // Unvalidated detail: no metrics, bounds or cadence may have started.
        expect(pendingReads).toHaveLength(0)
      } else {
        // Contract: validated detail starts metrics/bounds/cadence while the scoped alarm page is
        // unresolved. Exactly the currently selected row/window's single fan-out must exist.
        const pendingNonCadence = pendingReads.filter((call) => !call.url.endsWith('/frequency/profile'))
        expect(pendingNonCadence.length).toBeGreaterThan(0)
        expect(pendingNonCadence.every((call) => (call.params.uci ?? call.params.series_id) === older && call.params.start === originalStart)).toBe(true)
        expect(new Set(pendingNonCadence.map((call) => JSON.stringify([call.url, call.params]))).size).toBe(pendingNonCadence.length)
        const pendingCadence = pendingReads.filter((call) => call.url.endsWith('/frequency/profile'))
        expect(pendingCadence.length).toBeGreaterThan(0)
        // Protocols cadence uses the producer hash identity, asserted by its own producer test; the
        // other lanes forward the selected ID unchanged.
        if (lane.source !== 'proto_traffic') expect(pendingCadence.every((call) => call.params.uci === older)).toBe(true)
      }
      // Cutoff captured before the transition: the intentional older-window/older-row reads above
      // happened before it, so the later current-window/current-row identity checks exclude them.
      const cutoff = plotCalls().length

      if (transition === 'selection') {
        table.vm.$emit('select', checkpointMapped(lane.source, 4))
        await checkpointSettle()
        expect(ctx.store.selectorSelectedSeriesId).toBe(newer)
        expect(ctx.store.selectorDetail?.item.series_id).toBe(newer)
        expect(plotCalls().slice(cutoff).filter((call) => !call.url.endsWith('/frequency/profile')).every((call) => (call.params.uci ?? call.params.series_id) === newer)).toBe(true)
      } else if (transition === 'window') {
        ctx.app.setTimeRange('2026-12-02T00:00:00Z', '2026-12-03T00:00:00Z')
        await ctx.wrapper.find('.checkpoint-window').trigger('click')
        await checkpointSettle()
        expect(ctx.store.selectorQuery.start).not.toBe(originalStart)
        expect(ctx.store.selectorSelectedSeriesId).toBe(older)
        expect(ctx.store.selectorDetail?.item.series_id).toBe(older)
        const currentDetail = ctx.calls.filter((call) => call.url.endsWith('/selectors/detail')).at(-1)
        expect(currentDetail?.params.start).toBe(ctx.store.selectorQuery.start)
      } else {
        ctx.wrapper.unmount()
        leftPage = true
      }
      const readsBeforeRelease = plotCalls().map((call) => ({ url: call.url, params: { ...call.params } }))
      const authoritativeBeforeRelease = JSON.stringify({ selected: ctx.store.selectorSelectedSeriesId, detail: ctx.store.selectorDetail, detailError: ctx.store.selectorDetailError, detailLoading: ctx.store.selectorDetailLoading, alarm: ctx.store.selectorAlarmPage, alarmError: ctx.store.selectorAlarmPageError, alarmLoading: ctx.store.selectorAlarmPageLoading })
      if (transition !== 'unmount') {
        expect(readsBeforeRelease.length).toBeGreaterThan(cutoff)
        expect(ctx.store.selectorDetailError).toBeNull()
        expect(ctx.store.selectorAlarmPageError).toBeNull()
        expect(ctx.store.selectorDetailLoading).toBe(false)
        expect(ctx.store.selectorAlarmPageLoading).toBe(false)
        if (transition === 'window') {
          expect(readsBeforeRelease.slice(cutoff).filter((call) => !call.url.endsWith('/frequency/profile')).every((call) => call.params.start === ctx.store.selectorQuery.start)).toBe(true)
        }
      }
      if (outcome === 'error') rejectPending(new Error('late-irrelevant-response'))
      else resolvePending(endpoint === 'detail' ? detailResponse(older) : alarmResponse())
      await checkpointSettle()
      // Store-only generation checks are not sufficient: exercise real page
      // continuations and assert their actual plot/cadence network requests.
      expect(plotCalls().map((call) => ({ url: call.url, params: { ...call.params } }))).toEqual(readsBeforeRelease)
      if (transition !== 'unmount') {
        expect(JSON.stringify({ selected: ctx.store.selectorSelectedSeriesId, detail: ctx.store.selectorDetail, detailError: ctx.store.selectorDetailError, detailLoading: ctx.store.selectorDetailLoading, alarm: ctx.store.selectorAlarmPage, alarmError: ctx.store.selectorAlarmPageError, alarmLoading: ctx.store.selectorAlarmPageLoading })).toBe(authoritativeBeforeRelease)
      }
      // Unmount guards page continuations; it does not promise cancellation of
      // the reusable producer store's already-issued detail/alarm GET.
    } finally { if (!leftPage) ctx.wrapper.unmount() }
  })
})

describe.each(checkpointLanes)('latest window intent for $source soft reloads', (lane) => {
  it('does not let a deferred older rolling reload displace a newer manual window', async () => {
    const ctx = await checkpointMount(lane)
    try {
      const poll = (globalThis as unknown as { usePolling: { mock: { calls: Array<[() => Promise<void>]> } } }).usePolling.mock.calls.at(-1)![0]
      vi.useFakeTimers({ toFake: ['Date'] })
      const t0 = Date.parse('2026-12-05T12:00:00Z')
      vi.setSystemTime(t0)
      ctx.app.setLiveMode(true)
      const windowMs = ctx.app.liveIntervalSeconds * 1000
      // First live poll moves off the historic window (not yet an equivalent rolling window).
      await poll()
      await checkpointSettle()
      expect(ctx.store.selectorQuery.start).toBe(new Date(t0 - windowMs).toISOString())

      // Second poll is a real rolling advance; hold its first await (alarm groups) open.
      vi.setSystemTime(t0 + 10_000)
      const olderStart = new Date(t0 + 10_000 - windowMs).toISOString()
      let releaseOlder: () => void = () => { throw new Error('older rolling reload did not reach its groups read') }
      let hold: Promise<unknown> | null = new Promise((resolve) => {
        releaseOlder = () => resolve({ data: ctx.first50, row_count: 731, parameters: {} })
      })
      ctx.interceptors.set('/anomalies/groups', () => {
        if (hold) {
          const pending = hold
          hold = null
          return pending
        }
        return { data: ctx.first50, row_count: 731, parameters: {} }
      })
      const olderReload = poll()
      await checkpointSettle()
      expect(hold).toBeNull()

      // Newer user intent: leave live mode and apply an exact manual window.
      const manualStart = '2026-12-03T00:00:00Z'
      const manualStop = '2026-12-04T00:00:00Z'
      ctx.app.setLiveMode(false)
      ctx.app.setTimeRange(manualStart, manualStop)
      // Fake Date moved backwards after mount, so a DOM click can be rejected by Vue's
      // invoker (event timestamp earlier than listener attach). Emit the stub's declared event.
      const groupsBeforeManual = ctx.calls.filter((call) => call.url.endsWith('/anomalies/groups')).length
      ctx.wrapper.findComponent({ name: 'SharedTimeToolbarRow' }).vm.$emit('update')
      await checkpointSettle()
      // The manual intent must issue its own groups GET with the exact manual start
      // while the older rolling groups read is still unreleased.
      expect(hold).toBeNull()
      const manualGroups = ctx.calls.filter((call) => call.url.endsWith('/anomalies/groups')).slice(groupsBeforeManual)
      expect(manualGroups.length).toBeGreaterThan(0)
      expect(manualGroups.some((call) => call.method === 'GET' && call.params.start === manualStart)).toBe(true)
      expect(ctx.store.selectorQuery.start).toBe(manualStart)
      expect(ctx.store.selectorQuery.stop).toBe(manualStop)
      expect(ctx.store.selectorDetail?.item.series_id).toBe(ctx.store.selectorSelectedSeriesId)

      const callsBeforeRelease = ctx.calls.length
      const stateBeforeRelease = JSON.stringify({ query: ctx.store.selectorQuery, page: ctx.store.selectorPage, selected: ctx.store.selectorSelectedSeriesId, detail: ctx.store.selectorDetail, detailError: ctx.store.selectorDetailError, alarm: ctx.store.selectorAlarmPage, alarmError: ctx.store.selectorAlarmPageError, pageError: ctx.store.selectorPageError })
      releaseOlder()
      await olderReload
      await checkpointSettle()

      // The released older reload must neither query, nor plot, nor change the selected window.
      // (The shared groups store may legitimately re-scope the current alarm page; only the
      // older reload's selector/plot/cadence continuation is forbidden.)
      const afterRelease = ctx.calls.slice(callsBeforeRelease)
      expect(afterRelease.filter((call) => /\/selectors\/(?:page|detail)$|\/anomalies\/(?:mac\/|proto\/)?(?:bounds|intervals)$|\/frequency\/profile$/.test(call.url))).toHaveLength(0)
      expect(ctx.calls.filter((call) => !call.url.endsWith('/anomalies/groups') && call.params.start === olderStart)).toHaveLength(0)
      expect(afterRelease.every((call) => call.params.start === undefined || call.params.start === manualStart)).toBe(true)
      expect(ctx.store.selectorQuery.start).toBe(manualStart)
      expect(ctx.store.selectorQuery.stop).toBe(manualStop)
      expect(JSON.stringify({ query: ctx.store.selectorQuery, page: ctx.store.selectorPage, selected: ctx.store.selectorSelectedSeriesId, detail: ctx.store.selectorDetail, detailError: ctx.store.selectorDetailError, alarm: ctx.store.selectorAlarmPage, alarmError: ctx.store.selectorAlarmPageError, pageError: ctx.store.selectorPageError })).toBe(stateBeforeRelease)
    } finally {
      vi.useRealTimers()
      ctx.wrapper.unmount()
    }
  })
})

describe('actual Protocols producer plotting and cadence identity', () => {
  it.each([
    ['numeric', '36545455', '36545455', '36545455'],
    ['hash with readable plotting identity', '36545455', 'Ethernet:LLDP', '36545455'],
    ['raw stack', 'Ethernet:IPv4:TCP', 'Ethernet:IPv4:TCP', '1435473285'],
    ['suffixed stack', 'Ethernet:PROFINET_RT:PROFINET_RT_IO', 'Ethernet:PROFINET_RT:PROFINET_RT_IO', '481221027'],
    ['null plotting fallback', 'Ethernet:LLDP', null, '36545455'],
  ] as const)('forwards %s without normalizing producer or selected identities', async (_name, selected, timeseriesId, cadenceId) => {
    const lane = checkpointLanes[2]!
    const ctx = await checkpointMount(lane, { proto: selected }, (fixture) => {
      fixture.interceptors.set('/selectors/page', (params) => ({ items: [{ ...item('proto_traffic', selected), timeseries_id: timeseriesId }], total: 1, offset: 0, limit: 50, has_more: false, source: 'proto_traffic', start: params.start, stop: params.stop, silent_profiled_total: 0, work_scope: 'global_grouping_scan' }))
      fixture.interceptors.set('/selectors/detail', (params) => ({ item: { ...item('proto_traffic', String(params.series_id)), timeseries_id: timeseriesId }, work_scope: 'global_grouping_scan' }))
    })
    try {
      expect(ctx.store.selectorSelectedSeriesId).toBe(selected)
      expect(ctx.store.selectorDetail?.item.timeseries_id).toBe(timeseriesId)
      const bounds = ctx.calls.filter((call) => call.url === '/api/v1/anomalies/proto/bounds')
      expect(bounds.length).toBeGreaterThan(0)
      expect(bounds.every((call) => call.params.series_id === (timeseriesId ?? selected))).toBe(true)
      const cadence = ctx.calls.filter((call) => call.url === '/api/v1/frequency/profile')
      expect(cadence.length).toBeGreaterThan(0)
      // Exact independently recorded backend vectors from protoHash.test.ts,
      // not the same helper used by the production consumer as its own oracle.
      expect(cadence.every((call) => call.params.uci === cadenceId && call.params.module === 'proto_traffic')).toBe(true)
    } finally { ctx.wrapper.unmount() }
  })
})
