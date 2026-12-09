import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { runInNewContext } from 'node:vm'
import { parse } from '@vue/compiler-sfc'
import { createPinia, setActivePinia } from 'pinia'
import { computed, ref } from 'vue'
import * as ts from 'typescript'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { useMacSourcesStore } from '~/stores/macSourcesStore'
import type { DeviceItem, InventoryTrafficPresenceResponse, SelectorPageResponse } from '~/types/api'
import { buildInventoryTrafficPresence } from '~/utils/inventory-presence'

// This is a tests-only, deliberately red regression against unchanged product code.
// All data is synthetic; no HTTP/database/configuration or product mutations.
const get = vi.fn()
vi.mock('~/composables/useApi', () => ({ useApi: () => ({ get }) }))
const START = '2026-11-30T23:00:00.000Z'
const STOP = '2026-12-03T11:00:00.000Z'
let pending: { resolve: (page: SelectorPageResponse) => void; reject: (error: Error) => void }[] = []
const firstPage = {
  source: 'mac_traffic', items: [{ series_id: 'synthetic-first-page', module: 'mac_traffic' }],
  total: 120, offset: 0, limit: 50, has_more: true, start: START, stop: STOP,
  silent_profiled_total: 0, work_scope: 'global_grouping_scan',
} as unknown as SelectorPageResponse

function actualMacOffset(store: ReturnType<typeof useMacSourcesStore>): number {
  const filename = resolve(process.cwd(), 'app/pages/mac-timeseries.vue')
  const { descriptor } = parse(readFileSync(filename, 'utf8'), { filename })
  const binding = descriptor.template!.content.match(/:offset="([^"]+)"/)?.[1]
  if (!binding) throw new Error('Actual MAC page offset binding missing')
  return runInNewContext(binding, { macSourcesStore: store }) as number
}

beforeEach(() => {
  setActivePinia(createPinia())
  pending = []
  get.mockReset()
  get.mockImplementation((_url, _params, options) => new Promise((resolve, reject) => {
    pending.push({ resolve, reject })
    options.signal.addEventListener('abort', () => reject(options.signal.reason))
  }))
})
afterEach(() => vi.useRealTimers())

describe('retained MAC rows must not be labelled as a pending or failed page', () => {
  async function initialized() {
    const store = useMacSourcesStore()
    const read = store.loadSelectorPage(0, 50)
    pending[0]!.resolve(firstPage)
    await read
    return store
  }

  it('keeps the displayed offset on the last successful page while Next is pending', async () => {
    const store = await initialized()
    const read = store.loadSelectorPage(50, 50)
    const offsetWhilePending = actualMacOffset(store)
    expect(store.selectorPage!.offset).toBe(0)
    pending[1]!.resolve({ ...firstPage, offset: 50, items: [{ series_id: 'synthetic-next-page' }] } as SelectorPageResponse)
    await read
    expect(offsetWhilePending).toBe(0)
    expect(actualMacOffset(store)).toBe(50)
  })

  it('keeps the retained page label truthful after a failed Next request', async () => {
    const store = await initialized()
    const read = store.loadSelectorPage(50, 50)
    pending[1]!.reject(new Error('isolated fixture: page read failed'))
    await read
    expect(store.selectorPage!.offset).toBe(0)
    expect(store.selectorPageError).toContain('page read failed')
    expect(actualMacOffset(store)).toBe(0)
  })

  it('allows an explicit retry of the same failed offset without automatic retries', async () => {
    const store = await initialized()
    const failed = store.loadSelectorPage(50, 50)
    pending[1]!.reject(new Error('isolated fixture: page read failed'))
    await failed
    expect(pending).toHaveLength(2)
    const retry = store.loadSelectorPage(50, 50)
    pending[2]!.resolve({ ...firstPage, offset: 50, items: [{ series_id: 'synthetic-next-page' }] } as SelectorPageResponse)
    await retry
    expect(store.selectorPage!.offset).toBe(50)
    expect(store.selectorPageError).toBeNull()
    expect(get.mock.calls.every(call => call[2].retry === 0 && call[2].timeout === 15000)).toBe(true)
  })

  it('retains data and aborts a hanging page at the existing 15-second deadline', async () => {
    vi.useFakeTimers()
    const store = await initialized()
    const read = store.loadSelectorPage(50, 50)
    await vi.advanceTimersByTimeAsync(15000)
    await read
    expect(store.selectorPage!.offset).toBe(0)
    expect(store.selectorPageError).toContain('15000ms')
    expect(store.selectorPageLoading).toBe(false)
    expect(pending).toHaveLength(2)
  })
})

function actualDeviceWindow(
  devices: Record<string, unknown>[],
  traffic: InventoryTrafficPresenceResponse | null = null,
) {
  const filename = resolve(process.cwd(), 'app/pages/devices.vue')
  const { descriptor } = parse(readFileSync(filename, 'utf8'), { filename })
  const source = ts.createSourceFile(filename, descriptor.scriptSetup!.content, ts.ScriptTarget.Latest, true)
  // The scan-only producer was removed. Execute the real new page consumer,
  // with its actual packet-presence predicate, not a test-only scan fallback.
  const statements = source.statements.filter(statement => ts.isVariableStatement(statement) &&
    statement.declarationList.declarations.some(d => ts.isIdentifier(d.name) && d.name.text === 'timeFilteredDevices'))
  if (statements.length !== 1) throw new Error('Actual inventory packet consumer missing')
  const code = ts.transpileModule(statements.map(s => s.getText(source)).join('\n') + '\nresult = timeFilteredDevices.value', {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS },
  }).outputText
  const context = {
    computed,
    filteredDevices: ref(devices),
    devicesStore: { devices: devices as unknown as DeviceItem[] },
    timeRange: ref({ start: START, stop: STOP }),
    trafficPresenceResponse: ref(traffic),
    buildInventoryTrafficPresence,
    result: null,
  }
  runInNewContext(code, context)
  return context.result as unknown as { _outsideTimeWindow: boolean }[]
}

describe('inventory scan metadata is not historical packet-presence evidence', () => {
  it('does not assert absence solely from a latest scan newer than the selected history', () => {
    const rows = actualDeviceWindow([{ id: 1, last_scan_at: '2026-12-07T12:00:00Z', interfaces: [] }])
    // Without captured-traffic evidence the honest state is unknown, not proven absence.
    expect(rows[0]!._outsideTimeWindow).not.toBe(true)
  })

  it('does not assert packet absence merely because scan metadata is missing', () => {
    const rows = actualDeviceWindow([{ id: 2, last_scan_at: null, interfaces: [] }])
    expect(rows[0]!._outsideTimeWindow).not.toBe(true)
  })

  it('does not count a timestamp exactly at exclusive To as inside the interval', () => {
    // The producer owns packet timestamps. A successful half-open query omits
    // packets exactly at To; execute the actual consumer of that absent result.
    // Missing traffic evidence would instead be unknown, never proven absent.
    const mac = '02:00:00:00:00:03'
    const rows = actualDeviceWindow(
      [{ id: 3, last_scan_at: STOP, interfaces: [{ mac_address: mac }] }],
      { start: START, stop: STOP, checked_macs: [mac], present_macs: [] },
    )
    expect(rows[0]!._outsideTimeWindow).toBe(true)
  })
})
