<template>
  <div>
    <q-page class="connections-page time-toolbar-page">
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
        :message="explicitGroupError ?? connectionsStore.selectorPageError ?? connectionsStore.selectorDetailError ?? connectionsStore.selectorAlarmPageError ?? timeseriesStore.error"
        @retry="retryReads()"
        @dismiss="dismissError()"
      />

      <div class="splitter-wrapper" style="position: relative">
        <q-inner-loading
          :showing="connectionsStore.selectorPageLoading && !connectionsStore.selectorPage"
          label="Loading connections…"
        />

        <q-splitter
          v-show="!!connectionsStore.selectorPage || (!initialDataLoading && !connectionsStore.selectorPageError)"
          v-model="splitterModel"
          :limits="[20, 60]"
          class="connections-splitter"
        >
          <template #before>
            <div class="panel-left q-pa-sm">
              <ConnectionSelectorTable
                ref="selectorTable"
                v-model:show-silent-profiled="boundShowSilentProfiled"
                :connections="selectorConnections"
                :initial-uci="initialUci"
                :initial-device-filter="initialDeviceFilter"
                :resolve-label="deviceLookup.labelForEndpoint"
                :show-port-column="boundShowPortColumn"
                :silent-profiled-count="connectionsStore.selectorPage?.silent_profiled_total ?? 0"
                server-mode
                :total-rows="connectionsStore.selectorPage?.total ?? 0"
                :offset="connectionsStore.selectorQuery.offset"
                :page-size="connectionsStore.selectorQuery.limit"
                :sort-by="connectionsStore.selectorQuery.sort"
                :descending="connectionsStore.selectorQuery.direction === 'desc'"
                :loading="connectionsStore.selectorPageLoading"
                :selected-key="connectionsStore.selectorSelectedSeriesId"
                @select="onConnectionSelect"
                @query-change="onSelectorQuery"
                @page-request="onPageRequest"
              />
            </div>
          </template>

          <template #after>
            <div class="panel-right">
              <SharedPanelSubjectHeading
                :label="selectedConnectionLabel"
                :raw-id="connectionsStore.selectorSelectedSeriesId"
                noun="connection"
                :icon="DOMAIN_ICONS.connections"
                :affected-features="selectedSeriesAlarmBadge.features"
                :affected-feature-state="selectedSeriesAlarmBadge.state"
                :feature-labels="featureLabels"
                :visible-features="boundVisibleFeatures"
                :rhythm-anomaly="selectedAlarmRhythmAnomaly"
                @reveal-feature="revealFeature"
              />
              <div v-if="connectionsStore.selectorAlarmPage" class="row items-center q-gutter-xs q-px-sm">
                <span class="text-caption text-muted">{{ connectionsStore.selectorAlarmPage.total }} alarms</span>
                <q-btn flat dense label="Previous alarms" :disable="connectionsStore.selectorAlarmPage.offset <= 0 || connectionsStore.selectorAlarmPageLoading" @click="loadAlarmPage(Math.max(0, connectionsStore.selectorAlarmPage!.offset - connectionsStore.selectorAlarmPage!.limit))" />
                <q-btn flat dense label="Next alarms" :disable="!connectionsStore.selectorAlarmPage.has_more || connectionsStore.selectorAlarmPageLoading" @click="loadAlarmPage(connectionsStore.selectorAlarmPage!.offset + connectionsStore.selectorAlarmPage!.limit)" />
              </div>
              <ConnectionRhythmLane
                v-if="connectionsStore.selectorSelectedSeriesId && displaySettings.featureToggles?.rhythmVisible"
                :selected-uci="connectionsStore.selectorSelectedSeriesId"
                :arrival-times="arrivalTimes"
                :time-range="chartTimeRange"
                :affected-features="selectedAlarmAffectedFeatures"
                :windows-visible="displaySettings.featureToggles?.windowsVisible"
                :forecast-visible="displaySettings.featureToggles?.forecastVisible"
              />
              <ConnectionFeaturePlotGrid
                v-model:visible-features="boundVisibleFeatures"
                v-model:columns="boundGridColumns"
                v-model:plot-size="boundPlotSize"
                v-model:show-envelope="boundShowEnvelope"
                v-model:show-port-column="boundShowPortColumn"
                v-model:sample-max-points="boundSampleMaxPoints"
                :selected-uci="connectionsStore.selectorSelectedSeriesId"
                :all-timeseries="allTimeseries"
                :feature-labels="featureLabels"
                :default-features="timeseriesStore.defaultVisibleFeatures"
                :anomaly-intervals="mappedAnomalyIntervals"
                :force-scatter="connectionIsSparse"
                :time-range="chartTimeRange"
                @jump="onSiblingJump"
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
      :default-features="timeseriesStore.defaultVisibleFeatures"
      :visible-features="boundVisibleFeatures"
      :grid-columns="boundGridColumns"
      :plot-size="boundPlotSize"
      :sample-max-points="boundSampleMaxPoints"
      :show-port-column="boundShowPortColumn"
      @update:visible-features="boundVisibleFeatures = $event"
      @update:grid-columns="boundGridColumns = $event"
      @update:plot-size="boundPlotSize = $event"
      @update:sample-max-points="boundSampleMaxPoints = $event"
      @update:show-port-column="boundShowPortColumn = $event"
      @commit="persistDisplaySettings"
    />
  </div>
</template>

<script setup lang="ts">
import type { FeatureTimeseries, FeatureName, AnomalyInterval, EnvelopeMode, Connection } from '~/types/golden-data'
import type { AnomalyGroupItem } from '~/types/api'
import { useConnectionsStore } from '~/stores/connectionsStore'
import { useFrequencyStore } from '~/stores/frequencyStore'
import { useTimeseriesStore } from '~/stores/timeseriesStore'
import { invalidateTimeseriesRequests } from '~/stores/timeseriesStore'
import { useAlarmsStore } from '~/stores/alarmsStore'
import { useDeviceLookup } from '~/composables/useDeviceLookup'
import { useAppStore } from '~/stores/appStore'
import { provideChatContext } from '~/composables/useChatContext'
import { DOMAIN_ICONS } from '~/composables/useNavigation'
import { buildConnectionsContribution, buildTimeseriesSummary } from '~/utils/chatContext'
import { formatUci } from '~/utils/format'
import {
  chatPort,
  explicitAlarmGroupError,
  mergeScopeGroups,
  selectorAlarmScope,
  selectorBadge,
  selectorConnection,
  selectorSort,
} from '~/utils/selector-consumer'
import { useDisplaySettings } from '~/composables/useDisplaySettings'
import type { FeatureToggleDefinition } from '~/components/shared/DisplaySettingsDialog.vue'
import {
  isEquivalentRollingSelectorWindow,
  isSelectorDetailCurrent,
  loadSelectorDetail,
  refreshSelectorWindow,
} from '~/utils/selector-page-state'

definePageMeta({
  title: 'Connections',
})

const route = useRoute()
const appStore = useAppStore()
const connectionsStore = useConnectionsStore()
const timeseriesStore = useTimeseriesStore()
const frequencyStore = useFrequencyStore()
const alarmsStore = useAlarmsStore()
const deviceLookup = useDeviceLookup()
const initialDataLoading = ref(true)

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
  const evidence = connectionsStore.selectorAlarmPage?.items
  if (!evidence || !selectedAlarmGroupId.value) return undefined
  return evidence.find((item) => item.group_id === selectedAlarmGroupId.value)
})
const selectedAlarmAffectedFeatures = computed<string[]>(() => selectedAlarmSummary.value?.features ?? [])
const selectedAlarmRhythmAnomaly = computed<boolean>(() => selectedAlarmSummary.value?.rhythm_anomaly ?? false)
const selectedSeriesAlarmBadge = computed(() => selectorBadge(connectionsStore.selectorAlarmPage?.badge))
const selectorConnections = computed(() => (connectionsStore.selectorPage?.items ?? []).map(selectorConnection))
const selectedConnection = computed(() => {
  const item = connectionsStore.selectorDetail?.item
    ?? connectionsStore.selectorPage?.items.find((row) => row.series_id === connectionsStore.selectorSelectedSeriesId)
  return item ? selectorConnection(item) : undefined
})

const FEATURE_LABELS: Record<string, string> = {
  packet_count: 'Packet Count',
  total_volume: 'Total Volume',
  mean_packet_size: 'Mean Packet Size',
  min_packet_size: 'Min Packet Size',
  max_packet_size: 'Max Packet Size',
  mean_interarrival_time: 'Mean IAT',
  min_interarrival_time: 'Min IAT',
  max_interarrival_time: 'Max IAT',
  std_packet_size: 'Std Packet Size',
  std_interarrival_time: 'Std IAT',
}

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
  storageKey: 'connections:displaySettings',
  columnDefaults: {},
  featureToggleDefaults: { rhythmVisible: true, windowsVisible: false, forecastVisible: true },
})

const initialUci = computed(() => (route.query.uci as string) ?? '')
const initialDeviceFilter = computed(() => (route.query.device as string) ?? '')
const initialAlarmGroup = computed(() => (route.query.alarmGroup as string) ?? '')
const initialAlarmUci = computed(() => (route.query.alarmUci as string) ?? '')
if (initialUci.value) {
  connectionsStore.selectConnection(initialUci.value)
  connectionsStore.selectSelectorSeries(initialUci.value)
}

/**
 * Dropdown options for the alarm-filter select.
 */
const alarmGroupOptions = computed(() => {
  return mergeScopeGroups(alarmsStore.groups, explicitGroup.value).map((g) => ({
    label: Array.isArray(g.primary_type) ? g.primary_type.join(', ') : g.primary_type,
    value: g.id,
  }))
})

/**
 * Set of UCIs referenced by any alarm group inside the current time window.
 *
 * The ``Connection.state`` returned by the connections endpoint is always
 * ``'normal'`` because the backend has no anomaly information at that level.
 * The connections table derives the per-row status indicator from the
 * alarm groups instead: any UCI that is referenced by at least one alarm
 * group within the loaded time range is marked as ``'anomaly'``.
 *
 * The ``is_active`` flag from the backend is intentionally **not** used as
 * a filter here.  A group flips to ``is_active=false`` as soon as its
 * ``end_timestamp`` is in the past, which can happen mere seconds after a
 * short-lived alarm fires.  Filtering by ``is_active`` would clear the red
 * highlight while the user is still looking at the very alarm event that
 * appears in the alarms list, which is exactly the behavior we want to
 * avoid.  Both pages now agree: if an alarm group is in the queried
 * window, its connections render in the anomaly state.
 */
/**
 * Map feature labels with FeatureName type safety for the plot grid.
 */
const featureLabels = computed<Record<FeatureName, string>>(() => {
  return FEATURE_LABELS as Record<FeatureName, string>
})

/**
 * Build FeatureTimeseries array from timeseriesStore.visiblePlotData
 * to match the FeaturePlotGrid's expected props format.
 */
const allTimeseries = computed<FeatureTimeseries[]>(() => {
  const plotData = timeseriesStore.visiblePlotData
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

/**
 * Arrival timestamps for the RHYTHM lane markers.
 *
 * Reuses the packet_count series already loaded for the feature grid, so
 * the lane introduces no second timeseries request. Buckets with no
 * packets are not arrivals and are filtered out.
 */
const arrivalTimes = computed<string[]>(() => {
  const pktData = timeseriesStore.plotData['packet_count']
  if (!pktData) return []
  return pktData.filter((p) => (p.value ?? 0) > 0).map((p) => p.time)
})

/**
 * Connection-level sparsity flag based on the packet_count feature.
 *
 * When packet_count values are dominated by small constants (e.g., LLDP
 * sending exactly 1 packet per interval), ALL feature plots for this
 * connection should render as scatter points.
 */
const connectionIsSparse = computed<boolean>(() => {
  const pktData = timeseriesStore.plotData['packet_count']
  if (!pktData || pktData.length < 3) return false
  const values = pktData.map((p) => p.value).filter((v): v is number => v !== null)
  if (values.length < 3) return false
  const freq = new Map<number, number>()
  for (const v of values) {
    freq.set(v, (freq.get(v) ?? 0) + 1)
  }
  let maxCount = 0
  let dominantValue = 0
  for (const [val, count] of freq) {
    if (count > maxCount) {
      maxCount = count
      dominantValue = val
    }
  }
  return dominantValue <= 2 && maxCount / values.length > 0.8
})

/**
 * Map AlarmIntervalItem[] from store to AnomalyInterval[] for FeaturePlot.
 */
const mappedAnomalyIntervals = computed<AnomalyInterval[]>(() => {
  return timeseriesStore.anomalyIntervals.map((item) => ({
    start: item.start_timestamp,
    end: item.end_timestamp,
    label: item.anomaly_type ?? undefined,
  }))
})

/**
 * Current time window for chart x-axis bounds.
 *
 * Stored as a reactive ref and updated alongside every data fetch so
 * that the chart axis range always matches the queried window. A plain
 * `computed` over `freshApiTimeParams()` would cache the value because
 * `new Date()` is not a reactive dependency.
 */
const lastFetchParams = ref(appStore.freshApiTimeParams())
const chartTimeRange = ref(appStore.freshApiTimeParams())

/**
 * Readable name of the selected connection for the panel heading.
 *
 * A raw UCI is a nine-field slash-joined string, so it is condensed to the
 * "source → destination · protocol" form the table already shows (UI-094).
 */
const selectedConnectionLabel = computed<string | null>(() => {
  const uci = connectionsStore.selectorSelectedSeriesId
  const row = selectedConnection.value
  return row ? `${row.source} → ${row.destination} · ${row.protocol}` : uci ? formatUci(uci) : null
})

/**
 * Resolve the currently-applied time window and publish it to the reactive
 * display refs.
 *
 * This is the single source of truth for "which window does a fetch use".
 * It always re-reads {@link useAppStore.freshApiTimeParams} at call time, so
 * a fetch can never reuse a stale snapshot captured at an earlier moment
 * (the UI-017 stale-time-param bug). Both the connection-table query and the
 * feature-plot/bounds query draw their `start`/`stop` from here, keeping them
 * consistent with the Start/End fields and the LIVE rolling window alike.
 *
 * @returns The applied `{ start, stop }` window as ISO 8601 UTC strings.
 */
function applyCurrentWindow(): { start: string; stop: string } {
  const params = appStore.freshApiTimeParams()
  lastFetchParams.value = params
  chartTimeRange.value = params
  return params
}

/**
 * Two-way binding for visible features via the store.
 */
const boundVisibleFeatures = computed<FeatureName[]>({
  get: () => timeseriesStore.visibleFeatures as FeatureName[],
  set: (val: FeatureName[]) => timeseriesStore.setVisibleFeatures(val),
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

/**
 * Two-way binding for grid columns via the store.
 */
const boundGridColumns = computed<number>({
  get: () => timeseriesStore.gridColumns,
  set: (val: number) => timeseriesStore.setGridColumns(val),
})

/**
 * Two-way binding for plot size via the store.
 */
const boundPlotSize = computed<string>({
  get: () => timeseriesStore.plotSize,
  set: (val: string) => timeseriesStore.setPlotSize(val),
})

/**
 * Two-way binding for the envelope display mode via the store.
 */
const boundShowEnvelope = computed<EnvelopeMode>({
  get: () => timeseriesStore.showEnvelope,
  set: (val: EnvelopeMode) => timeseriesStore.setShowEnvelope(val),
})

/**
 * Two-way binding for the port column visibility via the connections store.
 */
const boundShowPortColumn = computed<boolean>({
  get: () => connectionsStore.showPortColumn,
  set: (val: boolean) => connectionsStore.setShowPortColumn(val),
})
const boundSampleMaxPoints = computed<number>({
  get: () => timeseriesStore.sampleMaxPoints,
  set: (val: number) => {
    timeseriesStore.setSampleMaxPoints(val)
    void softReload()
  },
})

/**
 * Two-way binding for the profiled-but-silent rows via the connections store.
 */
const boundShowSilentProfiled = computed<boolean>({
  get: () => connectionsStore.showSilentProfiled,
  set: (val: boolean) => {
    connectionsStore.setShowSilentProfiled(val)
    void connectionsStore.setSelectorQuery({ include_silent_profiled: val }).then(() => {
      if (connectionsStore.selectorSelectedSeriesId) return loadSelection()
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
  const changed = JSON.stringify(connectionsStore.selectorQuery.alarm_group_ids) !== JSON.stringify(patch.alarm_group_ids)
    || connectionsStore.selectorQuery.alarm_group_id !== patch.alarm_group_id
  if (changed) await connectionsStore.setSelectorQuery(patch)
  if (
    !unmounted
    && selectedAlarmGroupId.value === requested
    && connectionsStore.selectorSelectedSeriesId
    && connectionsStore.selectorDetail
  ) {
    await connectionsStore.loadSelectorAlarmPage(0, 100)
  }
}

function loadAlarmPage(offset: number): void {
  void connectionsStore.loadSelectorAlarmPage(offset, connectionsStore.selectorAlarmPage?.limit ?? 100)
}

function onSelectorQuery(query: { source_q?: string; destination_q?: string; protocol_q?: string }): void {
  void connectionsStore.setSelectorQuery(query)
}

function onPageRequest(request: { offset: number; limit: number; sortBy?: string; descending?: boolean }): void {
  const sort = selectorSort(request.sortBy, 'conn')
  const direction = request.descending ? 'desc' : 'asc'
  if (connectionsStore.selectorQuery.sort !== sort || connectionsStore.selectorQuery.direction !== direction) {
    void connectionsStore.setSelectorQuery({ sort, direction }).then(() => connectionsStore.loadSelectorPage(0, request.limit))
  } else {
    void connectionsStore.loadSelectorPage(request.offset, request.limit)
  }
}

/**
 * Request metrics/overlays for one validated selection and window.
 *
 * The window is the one the exact detail was validated for (the selector query),
 * never `lastFetchParams`, which a concurrent manual change or poll may already
 * have advanced. Same-identity error preservation is owned by the store via
 * `preserveOnError`; the page does not merge.
 */
async function loadSelectedPlots(
  seriesId: string,
  start: string,
  stop: string,
  preserveExistingData = false,
): Promise<void> {
  // No new request may start after the page is gone or once the selection was emptied.
  if (unmounted || connectionsStore.selectorSelectedSeriesId !== seriesId) return
  await Promise.allSettled([
    timeseriesStore.fetchAllForUci(seriesId, start, stop, { preserveOnError: preserveExistingData }),
    frequencyStore.fetchProfile(seriesId),
  ])
  // A stale continuation must not clear a NEWER selection's charts; only an emptied selection clears.
  if (connectionsStore.selectorSelectedSeriesId === null) {
    timeseriesStore.plotData = {}
    timeseriesStore.anomalyIntervals = []
    frequencyStore.clear()
  }
}

/** Bumped whenever the page changes or clears the selected key, so an in-flight load is never shared across selections. */
let selectionEpoch = 0
let selectionInflight: { key: string; promise: Promise<void> } | null = null

/** Identical selection loads (same epoch, key, window and alarm scope) share one in-flight execution. */
function loadSelection(preserveExistingData = false): Promise<void> {
  const selectedId = connectionsStore.selectorSelectedSeriesId
  if (!selectedId || unmounted) return Promise.resolve()
  const query = connectionsStore.selectorQuery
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
  const windowAtStart = `${connectionsStore.selectorQuery.start}|${connectionsStore.selectorQuery.stop}`
  // The store clears detail on selection/window change, so a matching cached detail is current for this window.
  const detailCached = isSelectorDetailCurrent(connectionsStore) && !connectionsStore.selectorDetailError
  if (!detailCached) {
    // The scoped alarm page is started by the store after detail applies but is NOT awaited:
    // metrics/overlays depend only on the exact detail, not on alarm-page completion.
    await loadSelectorDetail(connectionsStore, { awaitAlarmPage: false })
  } else if (
    (!connectionsStore.selectorAlarmPage || connectionsStore.selectorAlarmPageError)
    && !connectionsStore.selectorAlarmPageLoading
  ) {
    void connectionsStore.loadSelectorAlarmPage(0, 100)
  }
  // Start metrics only for the same epoch (A->B->A bumps it), selection and window, and only
  // while the retained detail is current for exactly that identity and window.
  if (
    unmounted
    || selectionEpoch !== epochAtStart
    || `${connectionsStore.selectorQuery.start}|${connectionsStore.selectorQuery.stop}` !== windowAtStart
    || connectionsStore.selectorSelectedSeriesId !== selectedId
    || connectionsStore.selectorDetailError
    || !isSelectorDetailCurrent(connectionsStore)
  ) return
  const { start, stop } = connectionsStore.selectorQuery
  await loadSelectedPlots(selectedId, start, stop, preserveExistingData)
}

watch(selectedAlarmGroupId, () => {
  if (!unmounted && !initialDataLoading.value) void updateAlarmScope()
})

watch(() => alarmsStore.groups, () => {
  if (!unmounted && !initialDataLoading.value) void updateAlarmScope()
})

/**
 * Load initial data on mount: connections list and feature names.
 */
async function loadInitialData(): Promise<void> {
  initialDataLoading.value = true
  const { start, stop } = applyCurrentWindow()
  await Promise.allSettled([
    timeseriesStore.fetchFeatures(),
    alarmsStore.fetchGroups({}, { start, stop }),
  ])
  if (unmounted) return
  applyExactDeepLink()
  const authoritative = await ensureExplicitGroup()
  if (unmounted) return
  const query = {
    start,
    stop,
    nonzero: true,
    include_silent_profiled: connectionsStore.showSilentProfiled,
    ...(initialUci.value ? { q: initialUci.value } : {}),
    ...currentAlarmScope(),
  }
  const queryChanged = Object.entries(query).some(([key, value]) =>
    JSON.stringify(connectionsStore.selectorQuery[key as keyof typeof connectionsStore.selectorQuery]) !== JSON.stringify(value),
  )
  await connectionsStore.setSelectorQuery(query)
  if (unmounted) return
  if (!queryChanged) await connectionsStore.refreshSelectorPage()
  if (
    !unmounted
    && connectionsStore.selectorSelectedSeriesId
    && !connectionsStore.selectorDetail
    && !connectionsStore.selectorDetailError
  ) {
    await loadSelection()
  }
  if (unmounted) return
  initialDataLoading.value = false
  // The selection changed or the window moved while the exact group read was pending.
  if (!authoritative) void updateAlarmScope()
}

/**
 * Full reload: fetch connections + features, then re-fetch selected UCI data.
 */
async function reload(): Promise<void> {
  await loadInitialData()
  if (!unmounted && connectionsStore.selectorSelectedSeriesId) await loadSelection()
}

function retryReads(): void {
  if (explicitGroupError.value) void updateAlarmScope()
  else if (connectionsStore.selectorPageError) void connectionsStore.refreshSelectorPage()
  else if (connectionsStore.selectorAlarmPageError) {
    void connectionsStore.loadSelectorAlarmPage(connectionsStore.selectorAlarmPage?.offset ?? 0, connectionsStore.selectorAlarmPage?.limit ?? 100)
  } else if (connectionsStore.selectorDetailError && connectionsStore.selectorSelectedSeriesId) void loadSelection()
  else void reload()
}

/**
 * Dismiss errors from both stores.
 */
function dismissError(): void {
  explicitGroupError.value = null
  connectionsStore.selectorPageError = null
  connectionsStore.selectorDetailError = null
  connectionsStore.selectorAlarmPageError = null
  timeseriesStore.error = null
}

/**
 * Handle connection selection from the table.
 */
async function onConnectionSelect(connection: Connection | null): Promise<void> {
  if (connection) {
    const previousId = connectionsStore.selectorSelectedSeriesId
    connectionsStore.selectConnection(connection.uci)
    connectionsStore.selectSelectorSeries(connection.uci)
    // Same-ID click keeps cached detail, alarms and charts; only a real selection change clears them.
    if (previousId !== connection.uci) {
      selectionEpoch += 1
      invalidateTimeseriesRequests()
      timeseriesStore.plotData = {}
      timeseriesStore.anomalyIntervals = []
      frequencyStore.clear()
    }
    await loadSelection()
  } else {
    selectionEpoch += 1
    invalidateTimeseriesRequests()
    connectionsStore.selectConnection(null)
    connectionsStore.selectSelectorSeries(null)
    timeseriesStore.plotData = {}
    timeseriesStore.anomalyIntervals = []
    frequencyStore.clear()
  }
}

/**
 * Jump to a base-key sibling UCI surfaced by the empty-metrics rotating-port
 * hint (UI-017b). Selects the sibling and loads its timeseries in the current
 * window so the operator immediately sees the active-port data.
 */
function onSiblingJump(uci: string): void {
  if (connectionsStore.selectorSelectedSeriesId !== uci) {
    selectionEpoch += 1
    invalidateTimeseriesRequests()
    timeseriesStore.plotData = {}
    timeseriesStore.anomalyIntervals = []
    frequencyStore.clear()
  }
  connectionsStore.selectConnection(uci)
  connectionsStore.selectSelectorSeries(uci)
  void loadSelection()
}

/**
 * Soft reload: refresh data without setting isLoading, preventing UI flicker.
 * Used when switching live intervals where the layout should stay stable.
 */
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
  const { start, stop } = applyCurrentWindow()
  await alarmsStore.fetchGroups({}, { start, stop })
  if (!isCurrentWindowIntent(intent, liveWindow)) return
  await ensureExplicitGroup()
  if (!isCurrentWindowIntent(intent, liveWindow)) return
  const patch = {
    start,
    stop,
    include_silent_profiled: connectionsStore.showSilentProfiled,
    ...currentAlarmScope(),
  }
  const nonWindowChanged = Object.entries(patch).some(([key, value]) =>
    key !== 'start' && key !== 'stop'
      && JSON.stringify(connectionsStore.selectorQuery[key as keyof typeof connectionsStore.selectorQuery]) !== JSON.stringify(value),
  )
  const changed = Object.entries(patch).some(([key, value]) =>
    JSON.stringify(connectionsStore.selectorQuery[key as keyof typeof connectionsStore.selectorQuery]) !== JSON.stringify(value),
  )
  const rollingWindow = liveWindow && !nonWindowChanged
    && isEquivalentRollingSelectorWindow(connectionsStore, start, stop)
  // A request for the previous window must never apply once the window moves, whether by
  // manual change or poll; the load below re-requests for the new window.
  if (connectionsStore.selectorQuery.start !== start || connectionsStore.selectorQuery.stop !== stop) {
    invalidateTimeseriesRequests()
  }
  if (rollingWindow) await refreshSelectorWindow(connectionsStore, start, stop)
  else await connectionsStore.setSelectorQuery(patch)
  if (!isCurrentWindowIntent(intent, liveWindow)) return
  if (!changed) await connectionsStore.refreshSelectorPage()
  if (isCurrentWindowIntent(intent, liveWindow) && connectionsStore.selectorSelectedSeriesId) await loadSelection(rollingWindow)
}

/**
 * Handle time toolbar updates — reload data with new time range.
 */
function onTimeUpdate(): void {
  softReload()
}

/**
 * Polling callback for live mode — re-fetch selected UCI data and the
 * alarm groups so the table's status column reflects the current state.
 */
async function pollLiveData(): Promise<void> {
  if (timeseriesStore.isLoading) return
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


/**
 * Pre-set the alarm filter dropdown when navigating from another page.
 *
 * Supports two lookup modes:
 * - ``?alarmGroup=<id>`` — direct group ID (from Alarms page)
 * - ``?alarmUci=<uci>`` — find the group that contains this UCI (from Topology page)
 *
 * The alarm groups are fetched asynchronously during ``loadInitialData()``,
 * so this watcher fires once the groups arrive and applies the filter
 * **exactly once** (controlled by ``deepLinkApplied``).  Without that
 * one-shot guard the filter would be re-applied on every live-mode
 * refresh, silently re-selecting an alarm the user just cleared from
 * the dropdown.
 */
const deepLinkApplied = ref(false)

watch(
  () => alarmsStore.groups,
  (groups) => {
    if (deepLinkApplied.value) return
    if (groups.length === 0) return
    if (!initialAlarmGroup.value && !initialAlarmUci.value) {
      deepLinkApplied.value = true
      return
    }

    if (initialAlarmGroup.value) {
      const match = groups.find((g) => String(g.id) === initialAlarmGroup.value)
      if (match) {
        selectedAlarmGroupId.value = match.id
        deepLinkApplied.value = true
        return
      }
      // Exact group outside the loaded first page: select it; it is read lazily by ID.
      applyExactDeepLink()
      return
    }

    if (initialAlarmUci.value) {
      const match = groups.find((g) => g.series_ids.includes(initialAlarmUci.value))
      if (match) {
        selectedAlarmGroupId.value = match.id
        deepLinkApplied.value = true
      }
    }
  },
  { immediate: true },
)

/**
 * Strip the deep-link query parameters from the URL once the user clears
 * the alarm filter so subsequent page reloads do not silently re-apply
 * the original filter.
 */
const router = useRouter()
watch(selectedAlarmGroupId, (val, prev) => {
  if (prev != null && val == null && (route.query.alarmGroup || route.query.alarmUci)) {
    const cleaned = { ...route.query }
    delete cleaned.alarmGroup
    delete cleaned.alarmUci
    router.replace({ path: route.path, query: cleaned })
  }
})

onMounted(() => {
  loadInitialData()
})

/**
 * Release the shared frequency state when leaving the page.
 *
 * The frequency store is a singleton used by the connections, Assets
 * and Protocols pages alike. Clearing on unmount keeps a stale `conn`
 * profile from being the store's content while another page's lane
 * mounts, and stops an in-flight request from landing after the page is
 * gone.
 */
onUnmounted(() => {
  unmounted = true
  invalidateTimeseriesRequests()
  frequencyStore.clear()
})

onBeforeUnmount(() => {
  connectionsStore.cancelSelectorPage()
})

provideChatContext(() => {
  const pktData = timeseriesStore.plotData['packet_count']
  const volData = timeseriesStore.plotData['total_volume']
  const selectedPackets = pktData ? pktData.reduce((s, p) => s + (p.value ?? 0), 0) : null
  const selectedBytes = volData ? volData.reduce((s, p) => s + (p.value ?? 0), 0) : null

  const contrib = buildConnectionsContribution({
    connections: selectorConnections.value.map((c) => ({
      uci: c.uci,
      source: c.source,
      destination: c.destination,
      protocol: c.protocol,
      port: chatPort(c.port),
      isWildcard: c.isWildcard,
      memberCount: c.memberCount ?? null,
    })),
    selectedConnection: selectedConnection.value
      ? {
          uci: selectedConnection.value.uci,
          source: selectedConnection.value.source,
          destination: selectedConnection.value.destination,
          protocol: selectedConnection.value.protocol,
          port: chatPort(selectedConnection.value.port),
          isWildcard: selectedConnection.value.isWildcard,
          memberCount: selectedConnection.value.memberCount ?? null,
        }
      : null,
    selectedPackets,
    selectedBytes,
    filters: {
      alarm_group_id: selectedAlarmGroupId.value ?? null,
      uci_query: initialUci.value || null,
      show_port_column: connectionsStore.showPortColumn,
    },
    totalConnections: connectionsStore.selectorPage?.total ?? 0,
  })

  if (connectionsStore.selectorSelectedSeriesId) {
    const summaryTable = buildTimeseriesSummary({
      seriesId: connectionsStore.selectorSelectedSeriesId,
      plotData: timeseriesStore.visiblePlotData,
      featureLabels: FEATURE_LABELS,
    })
    contrib.visible_data = [...(contrib.visible_data ?? []), ...summaryTable]
  }

  return contrib
})
</script>

<style scoped lang="scss">
.connections-page {
  display: flex;
  flex-direction: column;
  padding: $spacing-md;
  height: calc(100dvh - var(--cd-header-height, 51px));
  overflow: hidden;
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

.splitter-wrapper {
  flex: 1;
  min-height: 0;
  overflow: hidden;
}

.connections-splitter {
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
</style>
