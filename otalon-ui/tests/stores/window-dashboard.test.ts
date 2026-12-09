import { beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { mount } from '@vue/test-utils'
import { defineComponent, h, nextTick } from 'vue'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'

import { useDashboardStore } from '~/stores/dashboardStore'
import SignalKpiWidget from '~/components/dashboard/widgets/SignalKpiWidget.vue'
import AssetsKpiWidget from '~/components/dashboard/widgets/AssetsKpiWidget.vue'
import ConnectionsKpiWidget from '~/components/dashboard/widgets/ConnectionsKpiWidget.vue'
import ProtocolsKpiWidget from '~/components/dashboard/widgets/ProtocolsKpiWidget.vue'

vi.mock('~/composables/useNavigation', () => ({
  DOMAIN_ICONS: { assets: 'assets', connections: 'connections', protocols: 'protocols' },
}))

const kpi = (overrides: Record<string, unknown> = {}) => ({
  signal_color: 'success',
  anomaly_count: 0,
  classified_count: 0,
  device_count: 0,
  protocol_count: 0,
  connection_count: 0,
  top_connections: [],
  anomaly_limit_reached: false,
  ...overrides,
})

const KpiCardStub = defineComponent({
  props: {
    value: { type: [String, Number], default: '' },
    trendLabel: { type: String, default: '' },
  },
  setup(props) {
    return () => h('div', [String(props.value), props.trendLabel])
  },
})

const widgetMount = (component: unknown) =>
  mount(component as never, { global: { stubs: { SharedKpiCard: KpiCardStub } } })

function deferred<T>() {
  let resolve!: (value: T) => void
  let reject!: (reason?: unknown) => void
  const promise = new Promise<T>((res, rej) => {
    resolve = res
    reject = rej
  })
  return { promise, resolve, reject }
}

describe('dashboard KPI window lifecycle', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.stubGlobal('$fetch', vi.fn())
  })

  it('renders pending and unavailable instead of default zero or healthy claims', async () => {
    const pending = deferred<{ data: ReturnType<typeof kpi>[] }>()
    vi.mocked($fetch).mockReturnValueOnce(pending.promise as never)
    const store = useDashboardStore()
    const widgets = [SignalKpiWidget, AssetsKpiWidget, ConnectionsKpiWidget, ProtocolsKpiWidget]
      .map(widgetMount)

    const request = store.fetchKpis({ start: 'window-a', stop: 'window-b' })
    expect(store.kpis).toBeNull()
    expect(store.kpisLoading).toBe(true)
    await nextTick()
    for (const widget of widgets) expect(widget.text()).toContain('Loading')

    pending.reject({ message: 'unavailable' })
    await request
    expect(store.kpis).toBeNull()
    expect(store.kpisLoading).toBe(false)
    for (const widget of widgets) expect(widget.text()).toContain('Unavailable')
    expect(widgets[0].text()).not.toContain('All clear')
    expect(widgets[0].text()).not.toContain('active')
    expect(store.error).toContain('Failed to fetch KPIs')

    const pageSource = readFileSync(resolve(process.cwd(), 'app/pages/dashboard.vue'), 'utf8')
    expect(pageSource).toContain('<SharedErrorBanner :message="dashboardStore.error"')
  })

  it('shows genuine successful zero values and clears only the KPI error on recovery', async () => {
    const store = useDashboardStore()
    store.error = 'Failed to fetch recent alarms: unrelated'
    vi.mocked($fetch)
      .mockRejectedValueOnce({ message: 'temporary KPI failure' })
      .mockResolvedValueOnce({ data: [kpi()] } as never)

    await store.fetchKpis({ start: 'a', stop: 'b' })
    expect(store.kpis).toBeNull()
    expect(store.error).toContain('Failed to fetch KPIs')

    await store.fetchKpis({ start: 'a', stop: 'b' })
    expect(store.kpis?.anomaly_count).toBe(0)
    expect(store.kpis?.device_count).toBe(0)
    expect(store.kpisLoading).toBe(false)
    expect(store.error).toBe('Failed to fetch recent alarms: unrelated')
    expect(store.anomalyCount).toBe(0)
    const widgets = [SignalKpiWidget, AssetsKpiWidget, ConnectionsKpiWidget, ProtocolsKpiWidget]
      .map(widgetMount)
    for (const widget of widgets) expect(widget.text()).toContain('0')
    expect(widgets[0].text()).toContain('Normal')
    expect(widgets[0].text()).toContain('0 alarms in window')
  })

  it('keeps the newest requested window when responses resolve in reverse order', async () => {
    const first = deferred<{ data: ReturnType<typeof kpi>[] }>()
    const second = deferred<{ data: ReturnType<typeof kpi>[] }>()
    vi.mocked($fetch)
      .mockReturnValueOnce(first.promise as never)
      .mockReturnValueOnce(second.promise as never)
    const store = useDashboardStore()

    const oldRequest = store.fetchKpis({ start: 'old-start', stop: 'old-stop' })
    const newRequest = store.fetchKpis({ start: 'new-start', stop: 'new-stop' })
    expect(store.kpis).toBeNull()

    second.resolve({ data: [kpi({ device_count: 22 })] })
    await newRequest
    first.resolve({ data: [kpi({ device_count: 11 })] })
    await oldRequest

    expect(store.kpis?.device_count).toBe(22)
    expect(store.kpisLoading).toBe(false)
  })

  it('does not let an older failure replace the latest window or error', async () => {
    const first = deferred<{ data: ReturnType<typeof kpi>[] }>()
    const second = deferred<{ data: ReturnType<typeof kpi>[] }>()
    vi.mocked($fetch)
      .mockReturnValueOnce(first.promise as never)
      .mockReturnValueOnce(second.promise as never)
    const store = useDashboardStore()

    const oldRequest = store.fetchKpis({ start: 'old-start', stop: 'old-stop' })
    const newRequest = store.fetchKpis({ start: 'new-start', stop: 'new-stop' })
    second.resolve({ data: [kpi({ protocol_count: 4 })] })
    await newRequest
    first.reject({ message: 'old failure' })
    await oldRequest

    expect(store.kpis?.protocol_count).toBe(4)
    expect(store.error).toBeNull()
    expect(store.kpisLoading).toBe(false)
  })
})
