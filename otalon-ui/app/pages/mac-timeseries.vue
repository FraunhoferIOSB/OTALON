<template>
  <div>
    <q-page class="mac-timeseries-page time-toolbar-page">
      <SharedTimeToolbarRow toolbar-class="col" @update="onTimeUpdate" @refresh="reload()">
        <div class="alarm-filter-panel row items-center no-wrap q-gutter-x-sm">
          <span class="alarm-filter-label text-caption text-muted">Alarm Filter</span>
          <q-select
            v-model="selectedAlarmGroupId"
            :options="alarmGroupOptions"
            option-value="value"
            option-label="label"
            emit-value
            map-options
            dense
            outlined
            clearable
            placeholder="All"
            class="alarm-filter-select"
          >
            <template #prepend>
              <q-icon name="warning_amber" size="18px" />
            </template>
            <template #no-option>
              <q-item>
                <q-item-section class="text-grey">No alarms in time range</q-item-section>
              </q-item>
            </template>
          </q-select>
        </div>
        <q-btn flat dense round icon="tune" aria-label="Display settings" @click="displayDialogOpen = true" />
      </SharedTimeToolbarRow>

      <SharedErrorBanner
        :message="explicitGroupError ?? macSourcesStore.selectorPageError ?? macSourcesStore.selectorDetailError ?? macSourcesStore.selectorAlarmPageError ?? macTimeseriesStore.error"
        @retry="retryReads()"
        @dismiss="dismissError()"
      />

      <div class="splitter-wrapper" style="position: relative">
        <q-inner-loading
          :showing="macSourcesStore.selectorPageLoading && !macSourcesStore.selectorPage"
          label="Loading MAC addresses…"
        />

        <q-splitter
          v-show="!!macSourcesStore.selectorPage || (!initialDataLoading && !macSourcesStore.selectorPageError)"
          v-model="splitterModel"
          :limits="[20, 60]"
          class="mac-timeseries-splitter"
        >
          <template #before>
            <div class="panel-left q-pa-sm">
              <MacSelectorTable
                v-model:show-silent-profiled="boundShowSilentProfiled"
                :macs="selectorMacs"
                :initial-mac="initialMac"
                :visible-columns="boundVisibleTableColumns"
                :silent-profiled-count="macSourcesStore.selectorPage?.silent_profiled_total ?? 0"
                server-mode
                :total-rows="macSourcesStore.selectorPage?.total ?? 0"
                :offset="macSourcesStore.selectorPage?.offset ?? 0"
                :page-size="macSourcesStore.selectorPage?.limit ?? macSourcesStore.selectorQuery.limit"
                :sort-by="macSourcesStore.selectorQuery.sort"
                :descending="macSourcesStore.selectorQuery.direction === 'desc'"
                :loading="macSourcesStore.selectorPageLoading"
                :selected-key="macSourcesStore.selectorSelectedSeriesId"
                @select="onMacSelect"
                @query-change="onSelectorQuery"
                @page-request="onPageRequest"
              />
            </div>
          </template>

          <template #after>
            <div class="panel-right">
              <SharedPanelSubjectHeading
                :label="selectedMacLabel"
                :raw-id="macSourcesStore.selectorSelectedSeriesId"
                noun="asset"
                :icon="DOMAIN_ICONS.assets"
                :affected-features="selectedSeriesAlarmBadge.features"
                :affected-feature-state="selectedSeriesAlarmBadge.state"
                :feature-labels="featureLabels"
                :visible-features="boundVisibleFeatures"
                :rhythm-anomaly="selectedAlarmRhythmAnomaly"
                @reveal-feature="revealFeature"
              />
              <div v-if="macSourcesStore.selectorAlarmPage" class="row items-center q-gutter-xs q-px-sm">
                <span class="text-caption text-muted">{{ macSourcesStore.selectorAlarmPage.total }} alarms</span>
                <q-btn flat dense label="Previous alarms" :disable="macSourcesStore.selectorAlarmPage.offset <= 0 || macSourcesStore.selectorAlarmPageLoading" @click="loadAlarmPage(Math.max(0, macSourcesStore.selectorAlarmPage!.offset - macSourcesStore.selectorAlarmPage!.limit))" />
                <q-btn flat dense label="Next alarms" :disable="!macSourcesStore.selectorAlarmPage.has_more || macSourcesStore.selectorAlarmPageLoading" @click="loadAlarmPage(macSourcesStore.selectorAlarmPage!.offset + macSourcesStore.selectorAlarmPage!.limit)" />
              </div>
              <ConnectionRhythmLane
                v-if="macSourcesStore.selectorSelectedSeriesId && displaySettings.featureToggles?.rhythmVisible"
                :selected-uci="macSourcesStore.selectorSelectedSeriesId"
                :arrival-times="arrivalTimes"
                :time-range="chartTimeRange"
                :affected-features="selectedAlarmAffectedFeatures"
                :windows-visible="displaySettings.featureToggles?.windowsVisible"
                :forecast-visible="displaySettings.featureToggles?.forecastVisible"
                module="mac_traffic"
              />
              <MacFeaturePlotGrid
                v-model:visible-features="boundVisibleFeatures"
                v-model:columns="boundGridColumns"
                v-model:plot-size="boundPlotSize"
                v-model:show-envelope="boundShowEnvelope"
                v-model:visible-table-columns="boundVisibleTableColumns"
                v-model:sample-max-points="boundSampleMaxPoints"
                :selected-mac="macSourcesStore.selectorSelectedSeriesId"
                :all-timeseries="allTimeseries"
                :feature-labels="featureLabels"
                :default-features="macTimeseriesStore.defaultVisibleFeatures"
                :anomaly-intervals="mappedAnomalyIntervals"
                :time-range="chartTimeRange"
              />
            </div>
          </template>
        </q-splitter>
      </div>
    </q-page>
    <SharedDisplaySettingsDialog
      v-model="displaySettings"
      v-model:open="displayDialogOpen"
      :table-columns="[]"
      :feature-toggles="featureToggles"
      :feature-names="Object.keys(featureLabels)"
      :feature-labels="featureLabels"
      :default-features="macTimeseriesStore.defaultVisibleFeatures"
      :visible-features="boundVisibleFeatures"
      :grid-columns="boundGridColumns"
      :plot-size="boundPlotSize"
      :sample-max-points="boundSampleMaxPoints"
      :visible-table-columns="boundVisibleTableColumns"
      @update:visible-features="boundVisibleFeatures = $event"
      @update:grid-columns="boundGridColumns = $event"
      @update:plot-size="boundPlotSize = $event"
      @update:sample-max-points="boundSampleMaxPoints = $event"
      @update:visible-table-columns="boundVisibleTableColumns = $event"
      @commit="persistDisplaySettings"
    />
  </div>
</template>

<script setup lang="ts">
import type { FeatureTimeseries, FeatureName, AnomalyInterval, EnvelopeMode } from '~/types/golden-data'
import type { AnomalyGroupItem } from '~/types/api'
import { useMacSourcesStore } from '~/stores/macSourcesStore'
import { useMacTimeseriesStore } from '~/stores/macTimeseriesStore'
import { invalidateMacTimeseriesRequests } from '~/stores/macTimeseriesStore'
import { useFrequencyStore } from '~/stores/frequencyStore'
import { useAppStore } from '~/stores/appStore'
import { useAlarmsStore } from '~/stores/alarmsStore'
import { DOMAIN_ICONS } from '~/composables/useNavigation'
import { provideChatContext } from '~/composables/useChatContext'
import { buildMacTimeseriesContribution, buildTimeseriesSummary } from '~/utils/chatContext'
import type { FeatureToggleDefinition } from '~/components/shared/DisplaySettingsDialog.vue'
import { useDisplaySettings } from '~/composables/useDisplaySettings'
import {
  isEquivalentRollingSelectorWindow,
  isSelectorDetailCurrent,
  loadSelectorDetail,
  refreshSelectorWindow,
} from '~/utils/selector-page-state'
import {
  explicitAlarmGroupError,
  mergeScopeGroups,
  selectorAlarmScope,
  selectorBadge,
  selectorMac,
  selectorSort,
} from '~/utils/selector-consumer'

definePageMeta({
  title: 'Assets',
})

const route = useRoute()
const appStore = useAppStore()
const macSourcesStore = useMacSourcesStore()
const macTimeseriesStore = useMacTimeseriesStore()
const alarmsStore = useAlarmsStore()
const frequencyStore = useFrequencyStore()
const initialDataLoading = ref(true)

/**
 * Detection module whose frequency profiles this page inspects.
 *
 * `mac_traffic` series ids ARE the MAC addresses the page selects, so
 * the selected row id is passed to the frequency store unchanged.
 */
const FREQUENCY_MODULE = 'mac_traffic' as const

const splitterModel = ref(35)
const featureToggles: FeatureToggleDefinition[] = [
  { value: 'rhythmVisible', label: 'CADENCE widget', defaultValue: true },
  { value: 'windowsVisible', label: 'Windows', defaultValue: false },
  { value: 'forecastVisible', label: 'Forecast', defaultValue: true },
]
const {
  settings: displaySettings,
  dialogOpen: displayDialogOpen,
  persist: persistDisplaySettings,
} = useDisplaySettings({
  storageKey: 'mac-timeseries:displaySettings',
  columnDefaults: {},
  featureToggleDefaults: { rhythmVisible: true, windowsVisible: false, forecastVisible: true },
})
const selectedAlarmGroupId = ref<string | null>(null)

/**
 * Exact explicit alarm group (selected or deep-linked) that may lie outside the
 * first-50 list. Held page-locally so the shared Alarms pagination state is not
 * touched; `explicitGroupError` is set when the exact read fails or 404s.
 */
const explicitGroup = ref<AnomalyGroupItem | null>(null)
const explicitGroupError = ref<string | null>(null)
let explicitGroupRequest = 0
let explicitInflight: { id: string; window: unknown; request: number; promise: Promise<boolean> } | null = null
let unmounted = false

/** First producer summary of the selected group; port-collapse members may differ from the selected key. */
const selectedAlarmSummary = computed(() => {
  const evidence = macSourcesStore.selectorAlarmPage?.items
  if (!evidence || !selectedAlarmGroupId.value) return undefined
  return evidence.find((item) => item.group_id === selectedAlarmGroupId.value)
})
const selectedAlarmAffectedFeatures = computed<string[]>(() => selectedAlarmSummary.value?.features ?? [])
const selectedAlarmRhythmAnomaly = computed<boolean>(() => selectedAlarmSummary.value?.rhythm_anomaly ?? false)
const selectedSeriesAlarmBadge = computed(() => selectorBadge(macSourcesStore.selectorAlarmPage?.badge))
const selectorMacs = computed(() => (macSourcesStore.selectorPage?.items ?? []).map(selectorMac))

const initialMac = computed(() => (route.query.mac as string) ?? '')
const initialAlarmGroup = computed(() => (route.query.alarmGroup as string) ?? '')
if (initialMac.value) {
  macSourcesStore.selectMac(initialMac.value)
  macSourcesStore.selectSelectorSeries(initialMac.value)
}

const FEATURE_LABELS: Record<string, string> = {
  out_conn_count: 'Out Conn Count',
  out_total_packets: 'Out Total Packets',
  out_total_volume: 'Out Total Volume',
  out_unique_dst_count: 'Out Unique Dst',
  out_unique_proto_count: 'Out Unique Proto',
  in_conn_count: 'In Conn Count',
  in_total_packets: 'In Total Packets',
  in_total_volume: 'In Total Volume',
  in_unique_src_count: 'In Unique Src',
  ratio_in_out_packets: 'Ratio In/Out Packets',
  ratio_in_out_volume: 'Ratio In/Out Volume',
  total_unique_peers: 'Total Unique Peers',
  total_conn_count: 'Total Conn Count',
}

const featureLabels = computed<Record<FeatureName, string>>(() => {
  return FEATURE_LABELS as Record<FeatureName, string>
})

const lastFetchParams = ref(appStore.freshApiTimeParams())
const chartTimeRange = ref(appStore.freshApiTimeParams())

const boundVisibleFeatures = computed<FeatureName[]>({
  get: () => macTimeseriesStore.visibleFeatures as FeatureName[],
  set: (val: FeatureName[]) => macTimeseriesStore.setVisibleFeatures(val),
})

function revealFeature(feature: string): void {
  if (boundVisibleFeatures.value.includes(feature as FeatureName)) return
  boundVisibleFeatures.value = [...boundVisibleFeatures.value, feature as FeatureName]
}

watch(
  selectedAlarmAffectedFeatures,
  (features) => {
    if (features.length === 0) return
    features.forEach(revealFeature)
  },
  { immediate: true },
)

const boundGridColumns = computed<number>({
  get: () => macTimeseriesStore.gridColumns,
  set: (val: number) => macTimeseriesStore.setGridColumns(val),
})

const boundPlotSize = computed<string>({
  get: () => macTimeseriesStore.plotSize,
  set: (val: string) => macTimeseriesStore.setPlotSize(val),
})

const boundShowEnvelope = computed<EnvelopeMode>({
  get: () => macTimeseriesStore.showEnvelope,
  set: (val: EnvelopeMode) => macTimeseriesStore.setShowEnvelope(val),
})

const boundVisibleTableColumns = computed<string[]>({
  get: () => macTimeseriesStore.visibleTableColumns,
  set: (val: string[]) => macTimeseriesStore.setVisibleTableColumns(val),
})
const boundSampleMaxPoints = computed<number>({
  get: () => macTimeseriesStore.sampleMaxPoints,
  set: (val: number) => {
    macTimeseriesStore.setSampleMaxPoints(val)
    void softReload()
  },
})

const boundShowSilentProfiled = computed<boolean>({
  get: () => macTimeseriesStore.showSilentProfiled,
  set: (value: boolean) => {
    macTimeseriesStore.setShowSilentProfiled(value)
    void macSourcesStore.setSelectorQuery({ include_silent_profiled: value }).then(() => {
      if (macSourcesStore.selectorSelectedSeriesId) return loadSelection()
    })
  },
})

/**
 * Ensure the selected group is available for scoping.
 *
 * Groups inside the loaded first page need no request. Otherwise exactly one
 * bounded read by ID is made and kept page-locally; the shared Alarms store
 * state is never modified. Stale results (selection changed, newer request,
 * window reload, unmount) are dropped and reported as non-authoritative. A 404
 * or failed read leaves the group unresolved, so the scope fails closed
 * instead of substituting other groups.
 */
async function ensureExplicitGroup(): Promise<boolean> {
  const id = selectedAlarmGroupId.value
  if (!id || alarmsStore.groups.some((group) => group.id === id)) {
    explicitGroupRequest += 1
    explicitInflight = null
    explicitGroup.value = null
    explicitGroupError.value = null
    return true
  }
  if (explicitGroup.value?.id === id) {
    explicitGroupError.value = null
    return true
  }
  const windowAtStart = lastFetchParams.value
  if (explicitInflight && explicitInflight.id === id && explicitInflight.window === windowAtStart) {
    return explicitInflight.promise
  }
  const request = ++explicitGroupRequest
  explicitGroup.value = null
  explicitGroupError.value = null
  const current = (): boolean => !unmounted
    && request === explicitGroupRequest
    && selectedAlarmGroupId.value === id
    && lastFetchParams.value === windowAtStart
  const promise = (async (): Promise<boolean> => {
    try {
      const group = await alarmsStore.fetchGroupById(id)
      if (!current()) return false
      explicitGroup.value = group
      return true
    } catch (error: unknown) {
      if (!current()) return false
      explicitGroupError.value = explicitAlarmGroupError(id, error)
      return true
    } finally {
      if (explicitInflight?.request === request) explicitInflight = null
    }
  })()
  explicitInflight = { id, window: windowAtStart, request, promise }
  return promise
}

/** Alarm scope for the current selection; unresolved explicit selections fail closed. */
function currentAlarmScope() {
  return selectorAlarmScope(alarmsStore.groups, selectedAlarmGroupId.value, explicitGroup.value)
}

/**
 * Apply an exact `alarmGroup` deep link once. The ID is selected whether or not it
 * is inside the loaded first page; groups outside it are read lazily by exact ID.
 */
function applyExactDeepLink(): void {
  if (deepLinkApplied.value || selectedAlarmGroupId.value || !initialAlarmGroup.value) return
  selectedAlarmGroupId.value = initialAlarmGroup.value
  deepLinkApplied.value = true
}

async function updateAlarmScope(): Promise<void> {
  const requested = selectedAlarmGroupId.value
  const authoritative = await ensureExplicitGroup()
  if (!authoritative || unmounted || selectedAlarmGroupId.value !== requested) return
  const patch = currentAlarmScope()
  const changed = JSON.stringify(macSourcesStore.selectorQuery.alarm_group_ids) !== JSON.stringify(patch.alarm_group_ids)
    || macSourcesStore.selectorQuery.alarm_group_id !== patch.alarm_group_id
  if (changed) await macSourcesStore.setSelectorQuery(patch)
  if (
    !unmounted
    && selectedAlarmGroupId.value === requested
    && macSourcesStore.selectorSelectedSeriesId
    && macSourcesStore.selectorDetail
  ) {
    await macSourcesStore.loadSelectorAlarmPage(0, 100)
  }
}

function onSelectorQuery(query: { q: string }): void {
  void macSourcesStore.setSelectorQuery(query)
}

function loadAlarmPage(offset: number): void {
  void macSourcesStore.loadSelectorAlarmPage(offset, macSourcesStore.selectorAlarmPage?.limit ?? 100)
}

function onPageRequest(request: { offset: number; limit: number; sortBy?: string; descending?: boolean }): void {
  const sort = selectorSort(request.sortBy, 'mac_traffic')
  const direction = request.descending ? 'desc' : 'asc'
  if (macSourcesStore.selectorQuery.sort !== sort || macSourcesStore.selectorQuery.direction !== direction) {
    void macSourcesStore.setSelectorQuery({ sort, direction }).then(() => macSourcesStore.loadSelectorPage(0, request.limit))
  } else {
    void macSourcesStore.loadSelectorPage(request.offset, request.limit)
  }
}

/**
 * Request metrics/overlays for one validated selection and window (the window the exact
 * detail was validated for, not `lastFetchParams`). Same-identity error preservation is
 * owned by the store via `preserveOnError`; the page does not merge.
 */
async function loadSelectedPlots(
  seriesId: string,
  start: string,
  stop: string,
  preserveExistingData = false,
): Promise<void> {
  // No new request may start after the page is gone or once the selection changed.
  if (unmounted || macSourcesStore.selectorSelectedSeriesId !== seriesId) return
  await Promise.allSettled([
    macTimeseriesStore.fetchAllForMac(seriesId, start, stop, { preserveOnError: preserveExistingData }),
    frequencyStore.fetchProfile(seriesId, FREQUENCY_MODULE),
  ])
  // A stale continuation must not clear a NEWER selection's charts; only an emptied selection
  // (or a page that was left while the request was in flight) clears.
  if (unmounted || macSourcesStore.selectorSelectedSeriesId === null) {
    macTimeseriesStore.plotData = {}
    macTimeseriesStore.anomalyIntervals = []
    frequencyStore.clear()
  }
}

/** Bumped whenever the page changes or clears the selected key, so an in-flight load is never shared across selections. */
let selectionEpoch = 0
let selectionInflight: { key: string; promise: Promise<void> } | null = null

/** Identical selection loads (same epoch, key, window and alarm scope) share one in-flight execution. */
function loadSelection(preserveExistingData = false): Promise<void> {
  const selectedId = macSourcesStore.selectorSelectedSeriesId
  if (!selectedId || unmounted) return Promise.resolve()
  const query = macSourcesStore.selectorQuery
  const key = JSON.stringify([selectionEpoch, selectedId, query.start, query.stop, query.alarm_group_ids ?? null, query.alarm_group_id ?? null, preserveExistingData])
  if (selectionInflight?.key === key) return selectionInflight.promise
  const entry = { key, promise: runSelection(selectedId, preserveExistingData) }
  selectionInflight = entry
  const clear = (): void => {
    if (selectionInflight === entry) selectionInflight = null
  }
  entry.promise.then(clear, clear)
  return entry.promise
}

async function runSelection(selectedId: string, preserveExistingData = false): Promise<void> {
  const epochAtStart = selectionEpoch
  const windowAtStart = `${macSourcesStore.selectorQuery.start}|${macSourcesStore.selectorQuery.stop}`
  // The store clears detail on selection/window change, so a matching cached detail is current for this window.
  const detailCached = isSelectorDetailCurrent(macSourcesStore) && !macSourcesStore.selectorDetailError
  if (!detailCached) {
    await loadSelectorDetail(macSourcesStore, { awaitAlarmPage: false })
  } else if (
    (!macSourcesStore.selectorAlarmPage || macSourcesStore.selectorAlarmPageError)
    && !macSourcesStore.selectorAlarmPageLoading
  ) {
    void macSourcesStore.loadSelectorAlarmPage(0, 100)
  }
  // Metrics depend only on the exact detail (the alarm page is not awaited), for the same
  // epoch (A->B->A bumps it), selection and window.
  if (
    unmounted
    || selectionEpoch !== epochAtStart
    || `${macSourcesStore.selectorQuery.start}|${macSourcesStore.selectorQuery.stop}` !== windowAtStart
    || macSourcesStore.selectorSelectedSeriesId !== selectedId
    || macSourcesStore.selectorDetailError
    || !isSelectorDetailCurrent(macSourcesStore)
  ) return
  macSourcesStore.selectMac(selectedId)
  const { start, stop } = macSourcesStore.selectorQuery
  await loadSelectedPlots(selectedId, start, stop, preserveExistingData)
}

watch(selectedAlarmGroupId, () => {
  if (!unmounted && !initialDataLoading.value) void updateAlarmScope()
})

const alarmGroupOptions = computed(() => mergeScopeGroups(alarmsStore.groups, explicitGroup.value).map((group) => ({
  label: Array.isArray(group.primary_type) ? group.primary_type[0] ?? '—' : group.primary_type,
  value: group.id,
})))

const allTimeseries = computed<FeatureTimeseries[]>(() => {
  const plotData = macTimeseriesStore.visiblePlotData
  return Object.entries(plotData).map(([feature, data]) => ({
    feature: feature as FeatureName,
    points: data.map((item) => ({
      time: item.time,
      value: item.value ?? 0,
      upper_bound: item.upper_bound,
      lower_bound: item.lower_bound,
      value_min: item.value_min ?? null,
      value_max: item.value_max ?? null,
      violation_low: item.violation_low,
      violation_high: item.violation_high,
    })),
  }))
})

const mappedAnomalyIntervals = computed<AnomalyInterval[]>(() => {
  return macTimeseriesStore.anomalyIntervals.map((item) => ({
    start: item.start_timestamp,
    end: item.end_timestamp,
    label: item.anomaly_type ?? undefined,
  }))
})

/**
 * Arrival timestamps for the RHYTHM lane markers.
 *
 * Reuses a packet series already loaded for the feature grid, so the
 * lane introduces no second timeseries request. Buckets with no packets
 * are not arrivals and are filtered out.
 */
const arrivalTimes = computed<string[]>(() => {
  const data = macTimeseriesStore.plotData['out_total_packets'] ?? macTimeseriesStore.plotData['in_total_packets']
  if (!data) return []
  return data.filter((p) => (p.value ?? 0) > 0).map((p) => p.time)
})

/**
 * Readable name for the selected asset, falling back to its MAC.
 *
 * Operator preference is a label over a raw identifier wherever a label
 * exists; the device inventory supplies hostnames for known assets.
 */
const selectedMacLabel = computed<string | null>(() => {
  const item = macSourcesStore.selectorDetail?.item
    ?? macSourcesStore.selectorPage?.items.find((row) => row.series_id === macSourcesStore.selectorSelectedSeriesId)
  return item ? item.name || item.ip || item.series_id : null
})

async function loadInitialData(): Promise<void> {
  initialDataLoading.value = true
  const params = appStore.freshApiTimeParams()
  lastFetchParams.value = params
  chartTimeRange.value = params
  const { start, stop } = params

  await Promise.allSettled([
    macTimeseriesStore.fetchFeatures(),
    alarmsStore.fetchGroups({ module: undefined }, { start, stop }),
  ])
  if (unmounted) return
  applyExactDeepLink()
  const authoritative = await ensureExplicitGroup()
  if (unmounted) return
  const query = {
    start,
    stop,
    nonzero: true,
    include_silent_profiled: macTimeseriesStore.showSilentProfiled,
    ...currentAlarmScope(),
  }
  const queryChanged = Object.entries(query).some(([key, value]) =>
    JSON.stringify(macSourcesStore.selectorQuery[key as keyof typeof macSourcesStore.selectorQuery]) !== JSON.stringify(value),
  )
  await macSourcesStore.setSelectorQuery(query)
  if (unmounted) return
  if (!queryChanged) await macSourcesStore.refreshSelectorPage()
  if (
    !unmounted
    && macSourcesStore.selectorSelectedSeriesId
    && !macSourcesStore.selectorDetail
    && !macSourcesStore.selectorDetailError
  ) {
    await loadSelection()
  }
  if (unmounted) return
  initialDataLoading.value = false
  // The selection changed or the window moved while the exact group read was pending.
  if (!authoritative) void updateAlarmScope()
}

async function reload(): Promise<void> {
  await loadInitialData()
  if (!unmounted && macSourcesStore.selectorSelectedSeriesId) await loadSelection()
}

function retryReads(): void {
  if (explicitGroupError.value) void updateAlarmScope()
  else if (macSourcesStore.selectorPageError) void macSourcesStore.refreshSelectorPage()
  else if (macSourcesStore.selectorAlarmPageError) {
    void macSourcesStore.loadSelectorAlarmPage(macSourcesStore.selectorAlarmPage?.offset ?? 0, macSourcesStore.selectorAlarmPage?.limit ?? 100)
  } else if (macSourcesStore.selectorDetailError && macSourcesStore.selectorSelectedSeriesId) void loadSelection()
  else void reload()
}

function dismissError(): void {
  explicitGroupError.value = null
  macSourcesStore.selectorPageError = null
  macSourcesStore.selectorDetailError = null
  macSourcesStore.selectorAlarmPageError = null
  macTimeseriesStore.error = null
}

async function onMacSelect(macItem: { mac: string } | null): Promise<void> {
  if (unmounted) return
  if (macItem) {
    const previousId = macSourcesStore.selectorSelectedSeriesId
    macSourcesStore.selectMac(macItem.mac)
    macSourcesStore.selectSelectorSeries(macItem.mac)
    // Same-ID click keeps cached detail, alarms and charts; only a real selection change clears them.
    if (previousId !== macItem.mac) {
      selectionEpoch += 1
      invalidateMacTimeseriesRequests()
      macTimeseriesStore.plotData = {}
      macTimeseriesStore.anomalyIntervals = []
      frequencyStore.clear()
    }
    await loadSelection()
  } else {
    selectionEpoch += 1
    invalidateMacTimeseriesRequests()
    macSourcesStore.selectMac(null)
    macSourcesStore.selectSelectorSeries(null)
    macTimeseriesStore.plotData = {}
    macTimeseriesStore.anomalyIntervals = []
    frequencyStore.clear()
  }
}

async function softReload(liveWindow = false): Promise<void> {
  await runSoftReload(++softReloadIntent, liveWindow)
}

/** Latest-window-intent counter; only the newest soft reload may publish after an await. */
let softReloadIntent = 0

/**
 * True while this reload is still the newest window intent. A captured rolling window
 * must also never publish once the app left actual live mode (a newer manual range).
 */
function isCurrentWindowIntent(intent: number, liveWindow: boolean): boolean {
  return !unmounted && intent === softReloadIntent && (!liveWindow || appStore.liveMode)
}

async function runSoftReload(intent: number, liveWindow: boolean): Promise<void> {
  const params = appStore.freshApiTimeParams()
  lastFetchParams.value = params
  chartTimeRange.value = params
  const { start, stop } = params
  await alarmsStore.fetchGroups({ module: undefined }, { start, stop })
  if (!isCurrentWindowIntent(intent, liveWindow)) return
  await ensureExplicitGroup()
  if (!isCurrentWindowIntent(intent, liveWindow)) return
  const patch = {
    start,
    stop,
    include_silent_profiled: macTimeseriesStore.showSilentProfiled,
    ...currentAlarmScope(),
  }
  const nonWindowChanged = Object.entries(patch).some(([key, value]) =>
    key !== 'start' && key !== 'stop'
      && JSON.stringify(macSourcesStore.selectorQuery[key as keyof typeof macSourcesStore.selectorQuery]) !== JSON.stringify(value),
  )
  const changed = Object.entries(patch).some(([key, value]) =>
    JSON.stringify(macSourcesStore.selectorQuery[key as keyof typeof macSourcesStore.selectorQuery]) !== JSON.stringify(value),
  )
  const rollingWindow = liveWindow && !nonWindowChanged
    && isEquivalentRollingSelectorWindow(macSourcesStore, start, stop)
  // A request for the previous window must never apply once the window moves (manual or poll).
  if (macSourcesStore.selectorQuery.start !== start || macSourcesStore.selectorQuery.stop !== stop) {
    invalidateMacTimeseriesRequests()
  }
  if (rollingWindow) await refreshSelectorWindow(macSourcesStore, start, stop)
  else await macSourcesStore.setSelectorQuery(patch)
  if (!isCurrentWindowIntent(intent, liveWindow)) return
  if (!changed) await macSourcesStore.refreshSelectorPage()
  if (isCurrentWindowIntent(intent, liveWindow) && macSourcesStore.selectorSelectedSeriesId) await loadSelection(rollingWindow)
}

function onTimeUpdate(): void {
  softReload()
}

async function pollLiveData(): Promise<void> {
  if (macTimeseriesStore.isLoading) return
  await softReload(true)
}

const liveEnabled = computed(() => appStore.liveMode)
const pollingInterval = computed(() => appStore.pollingIntervalMs)
usePolling(pollLiveData, pollingInterval, { enabled: liveEnabled })

watch(
  () => appStore.liveIntervalSeconds,
  () => {
    if (!appStore.liveMode) return
    softReload(true)
  },
)


const deepLinkApplied = ref(false)

watch(
  () => alarmsStore.groups,
  (groups) => {
    if (initialDataLoading.value) return
    if (deepLinkApplied.value) return
    if (groups.length === 0) return
    if (!initialAlarmGroup.value) {
      deepLinkApplied.value = true
      return
    }

    const match = groups.find((g) => String(g.id) === initialAlarmGroup.value)
    if (match) {
      selectedAlarmGroupId.value = match.id
      deepLinkApplied.value = true
    } else {
      // Exact group outside the loaded first page: select it; it is read lazily by ID.
      applyExactDeepLink()
    }
  },
  { immediate: true },
)

const router = useRouter()
watch(selectedAlarmGroupId, (val, prev) => {
  if (prev != null && val == null && route.query.alarmGroup) {
    const cleaned = { ...route.query }
    delete cleaned.alarmGroup
    router.replace({ path: route.path, query: cleaned })
  }
})

onMounted(() => {
  void loadInitialData()
})

/**
 * Release the shared frequency state when leaving the page.
 *
 * The frequency store is a singleton used by the connections, Assets
 * and Protocols pages alike. Clearing on unmount keeps a stale
 * `mac_traffic` profile from being the store's content while another
 * page's lane mounts, and stops an in-flight request from landing after
 * the page is gone.
 */
onUnmounted(() => {
  unmounted = true
  invalidateMacTimeseriesRequests()
  frequencyStore.clear()
})

onBeforeUnmount(() => {
  macSourcesStore.cancelSelectorPage()
})

provideChatContext(() => {
  const contrib = buildMacTimeseriesContribution({
    macs: selectorMacs.value.map((m) => ({ mac: m.mac, name: m.name, state: m.state })),
    selectedMac: macSourcesStore.selectorSelectedSeriesId
      ? {
          mac: macSourcesStore.selectorSelectedSeriesId,
          name: macSourcesStore.selectorDetail?.item.name ?? null,
          ip: macSourcesStore.selectorDetail?.item.ip ?? null,
          state: macSourcesStore.selectorDetail?.item.state,
        }
      : null,
    filters: {
      alarm_group_id: selectedAlarmGroupId.value ?? null,
    },
    totalMacs: macSourcesStore.selectorPage?.total ?? 0,
  })

  if (macSourcesStore.selectorSelectedSeriesId) {
    const summaryTable = buildTimeseriesSummary({
      seriesId: macSourcesStore.selectorSelectedSeriesId,
      plotData: macTimeseriesStore.visiblePlotData,
      featureLabels: FEATURE_LABELS,
    })
    contrib.visible_data = [...(contrib.visible_data ?? []), ...summaryTable]
  }

  return contrib
})
</script>

<style scoped lang="scss">
.mac-timeseries-page {
  display: flex;
  flex-direction: column;
  padding: $spacing-md;
  height: calc(100dvh - var(--cd-header-height, 51px));
  overflow: hidden;
}

.splitter-wrapper {
  flex: 1;
  min-height: 0;
  overflow: hidden;
}

.mac-timeseries-splitter {
  height: 100%;

  :deep(.q-splitter__before),
  :deep(.q-splitter__after) {
    overflow: hidden;
  }

  :deep(.q-splitter__separator) {
    background-color: var(--cd-border);
    width: 3px;

    &:hover {
      background-color: var(--q-primary);
    }
  }
}

.panel-left {
  height: 100%;
  overflow-y: auto;
}

.panel-right {
  height: 100%;
  overflow: hidden;
  display: flex;
  flex-direction: column;
}

/* The rhythm lane is a fixed-height strip; the feature grid keeps taking
   all remaining height so its own layout is untouched. */
.panel-right > .rhythm-lane {
  margin: $spacing-sm $spacing-sm 0;
}

.panel-right > .feature-plot-grid {
  flex: 1;
  min-height: 0;
}

.alarm-filter-panel {
  padding: 6px 12px;
  border-radius: $border-radius-md;
  background-color: var(--cd-surface);
  border: 1px solid var(--cd-border);
  flex-shrink: 0;
}

.alarm-filter-label {
  font-weight: 700;
  font-size: 12px;
  letter-spacing: 0.8px;
  white-space: nowrap;
}

.alarm-filter-select {
  min-width: 220px;

  :deep(.q-field__control) {
    min-height: 32px;
  }
}
</style>
