/**
 * Wire regression for the explicit-empty alarm-group scope.
 *
 * Drives the actual three Pinia stores, the actual `useApi` composable and the
 * actual ofetch serializer. Only the final transport (the `fetch` seam beneath
 * ofetch) is replaced: it records the real serialized URL and returns synthetic
 * selector envelopes. No `useApi` mock and no pre-serialization parameter check.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { createFetch } from 'ofetch'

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

const BASE = '/api/v1/timeseries/selectors'
const START = '2026-12-01T00:00:00Z'
const STOP = '2026-12-02T00:00:00Z'
const SERIES_ID = 'exact/series id'
const GROUP_A = '00000000-0000-4000-8000-000000000001'
const GROUP_B = '00000000-0000-4000-8000-000000000002'

interface RecordedRequest {
  method: string
  url: URL
  search: string
}

let recorded: RecordedRequest[] = []

function itemFor(source: SelectorSource): SelectorItem {
  return {
    module: source,
    series_id: SERIES_ID,
    timeseries_id: SERIES_ID,
    series_display: null,
    display_label: 'synthetic item',
    presence: 'live',
    profiled: false,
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
    source_label: null,
    destination_label: null,
    protocol: null,
    port: null,
    name: null,
    ip: null,
  }
}

function pageEnvelope(source: SelectorSource): SelectorPageResponse {
  return {
    items: [itemFor(source)],
    total: 1,
    limit: 50,
    offset: 0,
    has_more: false,
    source,
    start: START,
    stop: STOP,
    silent_profiled_total: 0,
    work_scope: 'database_page',
  }
}

function detailEnvelope(source: SelectorSource): SelectorDetailResponse {
  return { item: itemFor(source), work_scope: 'global_metadata_scan' }
}

const alarmEnvelope: SelectorAlarmPageResponse = {
  items: [],
  total: 0,
  limit: 100,
  offset: 0,
  has_more: false,
  badge: { features: [], state: null },
}

/** Transport seam: records the URL ofetch actually serialized, returns a synthetic envelope. */
async function transport(input: unknown, init?: { method?: string }): Promise<Response> {
  const text = String(input)
  const url = new URL(text, 'http://localhost')
  recorded.push({ method: init?.method ?? 'GET', url, search: url.search })
  const source = url.searchParams.get('source') as SelectorSource
  let body: unknown
  if (url.pathname === `${BASE}/page`) body = pageEnvelope(source)
  else if (url.pathname === `${BASE}/detail`) body = detailEnvelope(source)
  else if (url.pathname === `${BASE}/alarm-page`) body = alarmEnvelope
  else return new Response(JSON.stringify({ detail: 'unexpected route' }), { status: 500 })
  return new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' } })
}

const sources = [
  { name: 'conn', create: () => useConnectionsStore() },
  { name: 'mac_traffic', create: () => useMacSourcesStore() },
  { name: 'proto_traffic', create: () => useProtoSourcesStore() },
] as const

interface ScopeCase {
  label: string
  patch: { alarm_group_ids?: string[] }
  semantic: string[] | undefined
  wire: string[] | null
}

const scopes: ScopeCase[] = [
  { label: 'omitted', patch: {}, semantic: undefined, wire: null },
  { label: 'explicit empty', patch: { alarm_group_ids: [] }, semantic: [], wire: [''] },
  {
    label: 'repeated UUIDs',
    patch: { alarm_group_ids: [GROUP_A, GROUP_B] },
    semantic: [GROUP_A, GROUP_B],
    wire: [GROUP_A, GROUP_B],
  },
]

function sortedPairs(url: URL): string[][] {
  return Array.from(url.searchParams.entries()).sort((a, b) => (a.join('=') < b.join('=') ? -1 : 1))
}

function expectScopeOnWire(request: RecordedRequest, wire: string[] | null): void {
  if (wire === null) {
    expect(request.url.searchParams.has('alarm_group_ids')).toBe(false)
    expect(request.search).not.toContain('alarm_group_ids')
    return
  }
  expect(request.url.searchParams.getAll('alarm_group_ids')).toEqual(wire)
  expect(request.url.searchParams.has('alarm_group_ids')).toBe(true)
  if (wire.length === 1 && wire[0] === '') {
    // The real ofetch-serialized URL carries the exact singleton empty marker.
    expect(request.search).toMatch(/(?:^\?|&)alarm_group_ids=(?:&|$)/)
  }
}

describe('selector empty alarm scope on the real ofetch wire', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    recorded = []
    vi.stubGlobal('$fetch', createFetch({ fetch: transport as unknown as typeof globalThis.fetch }))
  })

  afterEach(() => {
    vi.unstubAllGlobals()
  })

  describe.each(sources)('$name', ({ name, create }) => {
    it.each(scopes)('page GET with $label scope', async ({ patch, semantic, wire }) => {
      const store = create()

      await store.setSelectorQuery({ start: START, stop: STOP, ...patch })

      expect(store.selectorQuery.alarm_group_ids).toEqual(semantic)
      expect(recorded).toHaveLength(1)
      const [request] = recorded
      expect(request!.method).toBe('GET')
      expect(request!.url.pathname).toBe(`${BASE}/page`)
      const scoped = sortedPairs(request!.url).filter(([key]) => key !== 'alarm_group_ids')
      expect(scoped).toEqual(
        [
          ['direction', 'asc'],
          ['include_silent_profiled', 'false'],
          ['limit', '50'],
          ['nonzero', 'false'],
          ['offset', '0'],
          ['sort', 'identity'],
          ['source', name],
          ['start', START],
          ['stop', STOP],
        ].sort((a, b) => (a.join('=') < b.join('=') ? -1 : 1)),
      )
      expectScopeOnWire(request!, wire)
      expect(store.selectorPage).toEqual(pageEnvelope(name))
    })

    it.each(scopes)('selected alarm-page GET with $label scope', async ({ patch, semantic, wire }) => {
      const store = create()
      await store.setSelectorQuery({ start: START, stop: STOP, ...patch })
      recorded = []

      store.selectSelectorSeries(SERIES_ID)
      await store.loadSelectorDetail()

      expect(store.selectorQuery.alarm_group_ids).toEqual(semantic)
      expect(recorded.map((r) => `${r.method} ${r.url.pathname}`)).toEqual([
        `GET ${BASE}/detail`,
        `GET ${BASE}/alarm-page`,
      ])
      const [detail, alarm] = recorded
      // Detail never carries the scope.
      expect(sortedPairs(detail!.url)).toEqual(
        [
          ['series_id', SERIES_ID],
          ['source', name],
          ['start', START],
          ['stop', STOP],
        ].sort((a, b) => (a.join('=') < b.join('=') ? -1 : 1)),
      )
      expect(detail!.url.searchParams.has('alarm_group_ids')).toBe(false)
      expect(sortedPairs(alarm!.url).filter(([key]) => key !== 'alarm_group_ids')).toEqual(
        [
          ['limit', '100'],
          ['offset', '0'],
          ['series_id', SERIES_ID],
          ['source', name],
          ['start', START],
          ['stop', STOP],
        ].sort((a, b) => (a.join('=') < b.join('=') ? -1 : 1)),
      )
      expectScopeOnWire(alarm!, wire)
      expect(store.selectorAlarmPage).toEqual(alarmEnvelope)
    })
  })
})
