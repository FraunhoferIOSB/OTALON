import { expect, test, type JSHandle, type Page } from '@playwright/test'
import {
  fixtureSeriesId,
  installTimeseriesFixtures,
  type TimeseriesPageFixture,
} from './timeseries-fixtures'

const pages: TimeseriesPageFixture[] = [
  {
    name: 'Connections',
    path: '/connections',
    table: '.q-table__middle',
    selectedRow: '.q-table__middle tr.selected',
    plotGrid: '.feature-plot-grid',
    seriesKey: 'connections',
    feature: 'packet_count',
  },
  {
    name: 'Assets',
    path: '/mac-timeseries',
    table: '.q-table__middle',
    selectedRow: '.q-table__middle tr.selected',
    plotGrid: '.feature-plot-grid',
    seriesKey: 'mac',
    feature: 'out_total_packets',
  },
  {
    name: 'Protocols',
    path: '/proto-timeseries',
    table: '.q-table__middle',
    selectedRow: '.q-table__middle tr.selected',
    plotGrid: '.feature-plot-grid',
    seriesKey: 'proto',
    feature: 'proto_total_packets',
  },
]

/**
 * Real data rows only. Quasar virtual scroll emits hidden `.q-virtual-scroll__padding`
 * placeholder rows (which still contain a `td`) before and after the rendered window.
 */
const DATA_ROW = 'tbody tr:not(.q-virtual-scroll__padding)'
const LIVE_TOGGLE = '.time-toolbar .live-toggle[role="switch"], .time-toolbar .live-toggle[role="checkbox"]'

/** Induced-red mode: replace the real toolbar node with a clone before the identity assertion. */
const NEGATIVE = process.env.TIMESERIES_NEGATIVE === '1'
/** Scroll retention is exercised unless explicitly disabled. */
const SCROLL_ENABLED = process.env.TIMESERIES_SCROLL !== '0'

const TICK_MS = 5_000
const TICKS = 3
const UPDATE_BUTTON = '.time-toolbar button[aria-label="Update data"]'

type EChartsLike = {
  getOption(): { series?: Array<{ name?: string; data?: unknown[] }> }
  isDisposed?: () => boolean
}

type ChartHost = HTMLElement & { __echartsInstance?: EChartsLike }

/** Live in-page references. Never serialized; only dereferenced inside the browser. */
type Refs = {
  toolbar: Element
  button: HTMLElement
  row: Element
  grid: Element
  chart: ChartHost
  canvas: HTMLCanvasElement
  instance: EChartsLike
}

type RefsHandle = JSHandle<Refs>

type ChartData = { length: number; signature: string }

type Scroll = { tableTop: number; tableMax: number; pageTop: number; pageMax: number }

async function waitForRenderedChart(page: Page, fixture: TimeseriesPageFixture): Promise<void> {
  await page.waitForFunction(
    ({ plotGrid }) => {
      const hosts = Array.from(document.querySelectorAll<ChartHost>(`${plotGrid} .chart-container`))
      return hosts.some((host) => host.querySelector('canvas') !== null && !!host.__echartsInstance)
    },
    { plotGrid: fixture.plotGrid },
  )
}

async function captureRefs(page: Page, fixture: TimeseriesPageFixture): Promise<RefsHandle> {
  return page.evaluateHandle(({ selectedRow, plotGrid, button }) => {
    const toolbar = document.querySelector('.time-toolbar')
    const buttonEl = document.querySelector<HTMLElement>(button)
    const row = document.querySelector(selectedRow)
    const grid = document.querySelector(plotGrid)
    if (!toolbar || !buttonEl || !row || !grid) {
      throw new Error('prerequisite: toolbar, update button, selected row or plot grid is missing')
    }
    const hosts = Array.from(grid.querySelectorAll<ChartHost>('.chart-container'))
    const chart = hosts.find((host) => host.querySelector('canvas') && host.__echartsInstance)
    const canvas = chart?.querySelector('canvas') ?? null
    const instance = chart?.__echartsInstance
    if (!chart || !canvas || !instance) {
      throw new Error('prerequisite: no chart container hosting a canvas and an ECharts instance')
    }
    return { toolbar, button: buttonEl, row, grid, chart, canvas, instance }
  }, { selectedRow: fixture.selectedRow, plotGrid: fixture.plotGrid, button: UPDATE_BUTTON })
}

async function readChart(refs: RefsHandle): Promise<ChartData> {
  return refs.evaluate((r) => {
    const series = r.instance.getOption().series ?? []
    const value = series.find((s) => s.name === 'Value')
    const data = value?.data ?? []
    const scalar = (point: unknown): unknown => {
      const inner = point && typeof point === 'object' && !Array.isArray(point) && 'value' in point
        ? (point as { value: unknown }).value
        : point
      return Array.isArray(inner) ? inner[inner.length - 1] : inner
    }
    return { length: data.length, signature: data.map((p) => String(scalar(p))).join(',') }
  })
}

async function readScroll(page: Page, fixture: TimeseriesPageFixture): Promise<Scroll> {
  return page.evaluate(({ table }) => {
    const el = document.querySelector(table)
    const root = document.scrollingElement ?? document.documentElement
    return {
      tableTop: el ? el.scrollTop : 0,
      tableMax: el ? el.scrollHeight - el.clientHeight : 0,
      pageTop: root.scrollTop,
      pageMax: root.scrollHeight - root.clientHeight,
    }
  }, { table: fixture.table })
}

/** Wait until the real client app has mounted and finished hydrating (before any clock freeze). */
async function waitForHydration(page: Page): Promise<void> {
  await page.waitForFunction(() => {
    const root = document.querySelector('#__nuxt') as (Element & { __vue_app__?: unknown }) | null
    if (!root || !root.__vue_app__ || document.readyState !== 'complete') return false
    try {
      const nuxt = (window as unknown as { useNuxtApp?: () => { isHydrating?: boolean } }).useNuxtApp?.()
      if (nuxt && nuxt.isHydrating) return false
    } catch {
      // Not exposed in this build; the mounted-app check above is the signal.
    }
    return true
  })
}

/**
 * The real `.time-toolbar .live-toggle` (role switch|checkbox, accessible name LIVE) must exist
 * exactly once, be enabled and be ON. It is switched on if needed; any failure is a hard error.
 */
async function ensureLive(page: Page): Promise<void> {
  const live = page.locator(LIVE_TOGGLE)
  const toolbar = page.locator('.time-toolbar')
  const named = toolbar
    .getByRole('switch', { name: /^live$/i })
    .or(toolbar.getByRole('checkbox', { name: /^live$/i }))
  await expect(live, 'prerequisite: exactly one LIVE toggle in the time toolbar').toHaveCount(1)
  await expect(live.and(named), 'prerequisite: LIVE toggle has accessible name LIVE').toHaveCount(1)
  await expect(live, 'prerequisite: LIVE toggle is enabled').toBeEnabled()
  await expect(live).toHaveAttribute('aria-checked', /^(true|false)$/)
  if ((await live.getAttribute('aria-checked')) === 'false') await live.click()
  await expect(live, 'prerequisite: LIVE mode is on').toHaveAttribute('aria-checked', 'true')
}

async function assertFeatureTitle(page: Page, fixture: TimeseriesPageFixture): Promise<void> {
  const card = page.locator(`${fixture.plotGrid} [data-feature="${fixture.feature}"]`).first()
  await expect(card, `prerequisite: feature ${fixture.feature} is rendered`).toBeVisible()
  await expect(card).not.toContainText('undefined')
}

async function assertIdentity(
  page: Page,
  fixture: TimeseriesPageFixture,
  refs: RefsHandle,
  label: string,
): Promise<void> {
  const same = await refs.evaluate((r, sel) => {
    const hosts = Array.from(document.querySelectorAll(`${sel.plotGrid} .chart-container`))
    return {
      toolbar: document.querySelector('.time-toolbar') === r.toolbar && r.toolbar.isConnected,
      button: document.querySelector(sel.button) === r.button && r.toolbar.contains(r.button),
      row: document.querySelector(sel.selectedRow) === r.row,
      grid: document.querySelector(sel.plotGrid) === r.grid,
      chart: hosts.includes(r.chart) && r.chart.isConnected,
      canvas: r.chart.contains(r.canvas) && r.canvas.isConnected,
      instance: r.chart.__echartsInstance === r.instance && r.instance.isDisposed?.() !== true,
    }
  }, { plotGrid: fixture.plotGrid, selectedRow: fixture.selectedRow, button: UPDATE_BUTTON })
  expect(same.toolbar, `${label}: time toolbar DOM node was replaced`).toBe(true)
  expect(same.button, `${label}: Update data button DOM node was replaced`).toBe(true)
  expect(same.row, `${label}: selected selector row DOM node was replaced`).toBe(true)
  expect(same.grid, `${label}: plot grid DOM node was replaced`).toBe(true)
  expect(same.chart, `${label}: chart container DOM node was replaced`).toBe(true)
  expect(same.canvas, `${label}: ECharts canvas DOM node was replaced`).toBe(true)
  expect(same.instance, `${label}: ECharts instance was replaced`).toBe(true)
}

async function isFocused(refs: RefsHandle): Promise<boolean> {
  return refs.evaluate((r) => document.activeElement === r.button)
}

type AlarmEvidence = {
  seriesId: string | null
  total: number
  offset: number
  groupIds: string[]
  badgeFeatures: string[]
  badgeState: string | null
  loading: boolean
  error: string | null
}

/**
 * Reads the retained selector alarm-page evidence (the data the evidence items and the heading
 * badge consume) from the page's own Pinia store for the given selected series. Returns null
 * while no alarm page has been stored for that selection.
 */
async function readAlarmEvidence(page: Page, seriesId: string): Promise<AlarmEvidence | null> {
  return page.evaluate((expectedSeriesId) => {
    type Store = Record<string, unknown>
    type Page = {
      total: number
      offset: number
      items: Array<{ group_id: string }>
      badge?: { features?: string[]; state?: string | null }
    }
    const root = document.querySelector('#__nuxt') as
      | (Element & { __vue_app__?: { config: { globalProperties: { $pinia?: { _s: Map<string, Store> } } } } })
      | null
    const pinia = root?.__vue_app__?.config.globalProperties.$pinia
    if (!pinia) throw new Error('prerequisite: Pinia is not reachable from the mounted app')
    for (const store of pinia._s.values()) {
      if (!('selectorAlarmPage' in store) || store.selectorSelectedSeriesId !== expectedSeriesId) continue
      const alarmPage = store.selectorAlarmPage as Page | null
      if (!alarmPage) return null
      const error = store.selectorAlarmPageError
      return {
        seriesId: store.selectorSelectedSeriesId as string | null,
        total: alarmPage.total,
        offset: alarmPage.offset,
        groupIds: alarmPage.items.map((item) => item.group_id),
        badgeFeatures: alarmPage.badge?.features ?? [],
        badgeState: alarmPage.badge?.state ?? null,
        loading: store.selectorAlarmPageLoading === true,
        error: error ? String(error) : null,
      }
    }
    return null
  }, seriesId)
}

/**
 * Proves a successful alarm-page read for the selected series was retained by the store that the
 * evidence consumers use (selection current, no error, not loading, expected group and badge).
 */
async function expectRetainedEvidence(
  page: Page,
  seriesId: string,
  fixture: TimeseriesPageFixture,
  expected: { groupId: string; total: number; badgeState: string },
  label: string,
): Promise<void> {
  await expect
    .poll(async () => readAlarmEvidence(page, seriesId), {
      message: `${label}: retained alarm evidence for the selected series was not stored`,
    })
    .toMatchObject({
      seriesId,
      total: expected.total,
      offset: 0,
      groupIds: [expected.groupId],
      badgeFeatures: [fixture.feature],
      badgeState: expected.badgeState,
      loading: false,
      error: null,
    })
}

/** The removed alarm count / Previous / Next strip must not exist, while the Alarm Filter remains. */
async function assertNoAlarmStrip(page: Page, label: string): Promise<void> {
  await expect(page.getByText(/^\s*\d+\s+alarms?\s*$/), `${label}: alarm count text rendered`).toHaveCount(0)
  await expect(page.getByText('Previous alarms'), `${label}: Previous alarms label rendered`).toHaveCount(0)
  await expect(page.getByText('Next alarms'), `${label}: Next alarms label rendered`).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Previous alarms' }), `${label}: Previous alarms button`).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Next alarms' }), `${label}: Next alarms button`).toHaveCount(0)
  await expect(page.getByText('Alarm Filter', { exact: true }), `${label}: Alarm Filter was removed`).toBeVisible()
  await expect(page.locator('.time-toolbar'), `${label}: time toolbar missing`).toBeVisible()
}

async function waitForChartChange(refs: RefsHandle, previous: ChartData, label: string): Promise<ChartData> {
  await expect
    .poll(async () => (await readChart(refs)).signature, {
      message: `${label}: Value series data did not change`,
    })
    .not.toBe(previous.signature)
  const next = await readChart(refs)
  expect(next.length, `${label}: Value series data is empty`).toBeGreaterThan(0)
  return next
}

for (const fixture of pages) {
  test(`${fixture.name}: live refresh updates plots without remounting`, async ({ page }) => {
    const controller = await installTimeseriesFixtures(page, fixture)
    await page.setViewportSize({ width: 1280, height: 560 })
    await page.clock.install({ time: new Date('2025-02-10T12:00:00.000Z') })
    await page.goto(fixture.path)
    await waitForHydration(page)

    const toolbar = page.locator('.time-toolbar')
    const table = page.locator(fixture.table)
    await expect(toolbar).toBeVisible()
    await expect(table).toBeVisible()

    // Explicitly select the first row before waiting for the chart canvas.
    const rows = table.locator(DATA_ROW).filter({ has: page.locator('td:visible') })
    await expect(rows.first()).toBeVisible()
    if (!(await rows.first().evaluate((el) => el.classList.contains('selected')))) {
      await rows.first().click()
    }
    await expect(rows.first()).toHaveClass(/selected/)
    await expect(page.locator(fixture.selectedRow)).toHaveCount(1)
    await expect.poll(() => controller.detailRequests.at(-1)).toBe(fixtureSeriesId(fixture.seriesKey, 0))

    await assertFeatureTitle(page, fixture)
    await expect(page.locator(`${fixture.plotGrid} .chart-container canvas`).first()).toBeVisible()
    await waitForRenderedChart(page, fixture)
    await ensureLive(page)
    await expect(page.locator(UPDATE_BUTTON)).toBeVisible()

    const refs = await captureRefs(page, fixture)
    let chart = await readChart(refs)
    expect(chart.length, 'initial Value series data is empty').toBeGreaterThan(0)

    // Scroll: require real overflow on at least one supported surface and exercise it.
    const scrolled: Array<'table' | 'page'> = []
    if (SCROLL_ENABLED) {
      const overflow = await readScroll(page, fixture)
      expect(
        Math.max(overflow.tableMax, overflow.pageMax),
        'prerequisite: no scroll surface has real overflow',
      ).toBeGreaterThan(0)
      if (overflow.tableMax > 0) {
        await table.hover()
        await page.mouse.wheel(0, Math.min(150, overflow.tableMax))
        const moved = await expect
          .poll(async () => (await readScroll(page, fixture)).tableTop, { timeout: 2_000 })
          .toBeGreaterThan(0)
          .then(() => true, () => false)
        if (moved) scrolled.push('table')
      }
      if (overflow.pageMax > 0) {
        await page.mouse.move(640, 4)
        await page.mouse.wheel(0, Math.min(150, overflow.pageMax))
        const moved = await expect
          .poll(async () => (await readScroll(page, fixture)).pageTop, { timeout: 2_000 })
          .toBeGreaterThan(0)
          .then(() => true, () => false)
        if (moved) scrolled.push('page')
      }
      expect(scrolled.length, 'prerequisite: no supported scroll surface actually scrolled').toBeGreaterThan(0)
    }

    // Focus the real toolbar Update data button without scrolling it into view.
    await page.locator(UPDATE_BUTTON).evaluate((el) => (el as HTMLElement).focus({ preventScroll: true }))
    expect(await isFocused(refs), 'prerequisite: Update data button did not take focus').toBe(true)
    const baseline = await readScroll(page, fixture)

    // Pause the fake clock so only explicit runFor ticks drive the app's polling.
    const fakeNow = await page.evaluate(() => Date.now())
    await page.clock.pauseAt(fakeNow + 100)

    for (let tick = 1; tick <= TICKS; tick += 1) {
      const label = `tick ${tick}`
      const countBefore = controller.refreshCount()
      await page.clock.runFor(TICK_MS)
      await expect
        .poll(() => controller.refreshCount(), { message: `${label}: no successful polling request` })
        .toBeGreaterThan(countBefore)
      chart = await waitForChartChange(refs, chart, label)

      if (NEGATIVE) {
        // Induced red: swap the real toolbar for a clone right before the identity oracle.
        await refs.evaluate(() => {
          const live = document.querySelector('.time-toolbar')
          if (!live) throw new Error('prerequisite: toolbar missing for induced replacement')
          live.replaceWith(live.cloneNode(true))
        })
      }

      await assertIdentity(page, fixture, refs, label)
      expect(await isFocused(refs), `${label}: Update data button lost focus`).toBe(true)
      if (scrolled.length > 0) {
        const now = await readScroll(page, fixture)
        if (scrolled.includes('table')) {
          expect(Math.abs(now.tableTop - baseline.tableTop), `${label}: table scroll position lost`).toBeLessThanOrEqual(1)
        }
        if (scrolled.includes('page')) {
          expect(Math.abs(now.pageTop - baseline.pageTop), `${label}: page scroll position lost`).toBeLessThanOrEqual(1)
        }
      }
    }

    // Controlled failure: exhaust all retries for this window before inspecting the chart.
    const preFailure = chart
    const successesBeforeFailure = controller.refreshCount()
    controller.failNextBounds()
    await page.clock.runFor(TICK_MS)
    await expect.poll(() => controller.failedBoundsCount, { message: 'failure: 503 was not served' }).toBeGreaterThan(0)
    const faultBanner = page.locator('.q-banner').filter({ hasText: /Failed to fetch some (?:MAC |protocol )?features: Backend is unavailable/ })
    await expect(faultBanner).toBeVisible()
    await assertIdentity(page, fixture, refs, 'failure')
    const afterFailure = await readChart(refs)
    expect(afterFailure.length, 'failure: Value series data was emptied').toBeGreaterThan(0)
    expect(afterFailure.signature, 'failure: Value series data changed on a failed poll').toBe(preFailure.signature)
    expect(controller.refreshCount(), 'failure: a successful bounds response was counted').toBe(successesBeforeFailure)

    // Recovery: the next tick succeeds and the same chart instance receives new data.
    await page.clock.runFor(TICK_MS)
    await expect
      .poll(() => controller.refreshCount(), { message: 'recovery: no successful polling request' })
      .toBeGreaterThan(successesBeforeFailure)
    chart = await waitForChartChange(refs, afterFailure, 'recovery')
    await expect(faultBanner).toHaveCount(0)
    await assertIdentity(page, fixture, refs, 'recovery')

    // Legitimate second row selection: the selected row (and chart data) may change.
    const countBeforeSelect = controller.refreshCount()
    await rows.nth(1).click()
    await expect(rows.nth(1)).toHaveClass(/selected/)
    await expect(rows.first()).not.toHaveClass(/selected/)
    await expect(page.locator(fixture.selectedRow)).toHaveCount(1)
    await expect.poll(() => controller.detailRequests.at(-1)).toBe(fixtureSeriesId(fixture.seriesKey, 1))
    await expect
      .poll(() => controller.refreshCount(), { message: 'second row: no data request after selection' })
      .toBeGreaterThan(countBeforeSelect)
    await waitForRenderedChart(page, fixture)

    const refs2 = await captureRefs(page, fixture)
    const second = await readChart(refs2)
    expect(second.length, 'second row: Value series data is empty').toBeGreaterThan(0)
    await page.clock.runFor(TICK_MS)
    await waitForChartChange(refs2, second, 'second row tick')
    await assertIdentity(page, fixture, refs2, 'second row tick')

    expect(controller.rejectedRequests, 'rejected non-loopback or mutating requests').toEqual([])
    expect(controller.unhandledRequests, 'requests without an explicit fixture').toEqual([])
  })
}

for (const fixture of pages) {
  test(`${fixture.name}: rolling refresh does not present retained alarms as current`, async ({ page }) => {
    const controller = await installTimeseriesFixtures(page, fixture, { rollingAlarmEvidence: true })
    await page.setViewportSize({ width: 1280, height: 560 })
    await page.clock.install({ time: new Date('2025-02-10T12:00:00.000Z') })
    await page.goto(fixture.path)
    await waitForHydration(page)

    const table = page.locator(fixture.table)
    await expect(page.locator('.time-toolbar')).toBeVisible()
    await expect(table).toBeVisible()
    const rows = table.locator(DATA_ROW).filter({ has: page.locator('td:visible') })
    await expect(rows.first()).toBeVisible()
    if (!(await rows.first().evaluate((el) => el.classList.contains('selected')))) {
      await rows.first().click()
    }
    await expect(rows.first()).toHaveClass(/selected/)
    await expect(page.locator(fixture.selectedRow)).toHaveCount(1)
    await expect.poll(() => controller.detailRequests.at(-1)).toBe(fixtureSeriesId(fixture.seriesKey, 0))
    await expect(page.locator(`${fixture.plotGrid} .chart-container canvas`).first()).toBeVisible()
    await waitForRenderedChart(page, fixture)
    await ensureLive(page)

    // Preconditions: the alarm-page response was served and retained for the usable selection,
    // so the absence checks below cannot pass merely because no strip would have rendered.
    const selectedSeriesId = fixtureSeriesId(fixture.seriesKey, 0)
    const firstAlarmWindow = controller.alarmPageRequests[0]
    expect(firstAlarmWindow, 'W1 alarm page was not requested').toBeDefined()
    await expectRetainedEvidence(
      page,
      selectedSeriesId,
      fixture,
      { groupId: 'fixture-w1', total: 102, badgeState: 'normal' },
      'W1',
    )
    await assertNoAlarmStrip(page, 'W1 before ticks')

    const refs = await captureRefs(page, fixture)
    const chartBefore = await readChart(refs)
    expect(chartBefore.length, 'initial Value series data is empty').toBeGreaterThan(0)
    const fakeNow = await page.evaluate(() => Date.now())
    await page.clock.pauseAt(fakeNow + 100)
    controller.holdNextAlarmPage()

    await page.clock.runFor(TICK_MS)
    await expect.poll(() => controller.heldAlarmPageCount, { message: 'W2 alarm page was not held' }).toBeGreaterThan(0)
    await expect
      .poll(() => controller.alarmPageRequests.at(-1)?.stop, { message: 'W2 alarm page did not advance its window' })
      .not.toBe(firstAlarmWindow.stop)
    const chartDuringPendingEvidence = await waitForChartChange(refs, chartBefore, 'W2 chart while alarms are pending')
    expect(chartDuringPendingEvidence.length, 'W2 Value series data is empty').toBeGreaterThan(0)

    // The alarm strip must stay absent while W2 evidence is pending (W1 evidence may be retained).
    await assertNoAlarmStrip(page, 'W2 pending')

    controller.releaseHeldAlarmPage()
    await expectRetainedEvidence(
      page,
      selectedSeriesId,
      fixture,
      { groupId: 'fixture-w2', total: 207, badgeState: 'anomaly' },
      'W2',
    )
    await assertNoAlarmStrip(page, 'W2 after successful tick')
    await assertIdentity(page, fixture, refs, 'W2 alarm recovery')
    expect(controller.rejectedRequests, 'rejected non-loopback or mutating requests').toEqual([])
    expect(controller.unhandledRequests, 'requests without an explicit fixture').toEqual([])
  })
}
