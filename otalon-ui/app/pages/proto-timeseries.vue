<template>
  <div>
    <q-page class="proto-timeseries-page time-toolbar-page">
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
        :message="explicitGroupError ?? protoSourcesStore.selectorPageError ?? protoSourcesStore.selectorDetailError ?? protoSourcesStore.selectorAlarmPageError ?? protoTimeseriesStore.error"
        @retry="retryReads()"
        @dismiss="dismissError()"
      />

      <div class="splitter-wrapper" style="position: relative">
        <q-inner-loading
          :showing="protoSourcesStore.selectorPageLoading && !protoSourcesStore.selectorPage"
          label="Loading protocols…"
        />

        <q-splitter
          v-show="!!protoSourcesStore.selectorPage || (!initialDataLoading && !protoSourcesStore.selectorPageError)"
          v-model="splitterModel"
          :limits="[20, 60]"
          class="proto-timeseries-splitter"
        >
          <template #before>
            <div class="panel-left q-pa-sm">
              <ProtoSelectorTable
                v-model:show-silent-profiled="boundShowSilentProfiled"
                :protos="selectorProtos"
                :initial-proto-id="initialProtoId"
                :show-id-column="boundShowIdColumn"
                :silent-profiled-count="protoSourcesStore.selectorPage?.silent_profiled_total ?? 0"
                server-mode
                :total-rows="protoSourcesStore.selectorPage?.total ?? 0"
                :offset="protoSourcesStore.selectorQuery.offset"
                :page-size="protoSourcesStore.selectorQuery.limit"
                :sort-by="protoSourcesStore.selectorQuery.sort"
                :descending="protoSourcesStore.selectorQuery.direction === 'desc'"
                :loading="protoSourcesStore.selectorPageLoading"
                :selected-key="protoSourcesStore.selectorSelectedSeriesId"
                @select="onProtoSelect"
                @query-change="onSelectorQuery"
                @page-request="onPageRequest"
              />
            </div>
          </template>

          <template #after>
            <div class="panel-right">
              <SharedPanelSubjectHeading
                :label="selectedProtoLabel"
                :raw-id="protoSourcesStore.selectorSelectedSeriesId"
                noun="protocol"
                :icon="DOMAIN_ICONS.protocols"
                :affected-features="selectedSeriesAlarmBadge.features"
                :affected-feature-state="selectedSeriesAlarmBadge.state"
                :feature-labels="featureLabels"
                :visible-features="boundVisibleFeatures"
                :rhythm-anomaly="selectedAlarmRhythmAnomaly"
                @reveal-feature="revealFeature"
              />
              <div v-if="protoSourcesStore.selectorAlarmPage" class="row items-center q-gutter-xs q-px-sm">
                <span class="text-caption text-muted">{{ protoSourcesStore.selectorAlarmPage.total }} alarms</span>
                <q-btn flat dense label="Previous alarms" :disable="protoSourcesStore.selectorAlarmPage.offset <= 0 || protoSourcesStore.selectorAlarmPageLoading" @click="loadAlarmPage(Math.max(0, protoSourcesStore.selectorAlarmPage!.offset - protoSourcesStore.selectorAlarmPage!.limit))" />
                <q-btn flat dense label="Next alarms" :disable="!protoSourcesStore.selectorAlarmPage.has_more || protoSourcesStore.selectorAlarmPageLoading" @click="loadAlarmPage(protoSourcesStore.selectorAlarmPage!.offset + protoSourcesStore.selectorAlarmPage!.limit)" />
              </div>
              <ConnectionRhythmLane
                v-if="frequencySeriesId && displaySettings.featureToggles?.rhythmVisible"
                :selected-uci="frequencySeriesId"
                :arrival-times="arrivalTimes"
                :time-range="chartTimeRange"
                :affected-features="selectedAlarmAffectedFeatures"
                :windows-visible="displaySettings.featureToggles?.windowsVisible"
                :forecast-visible="displaySettings.featureToggles?.forecastVisible"
                module="proto_traffic"
              />
              <ProtoFeaturePlotGrid
                v-model:visible-features="boundVisibleFeatures"
                v-model:columns="boundGridColumns"
                v-model:plot-size="boundPlotSize"
                v-model:show-envelope="boundShowEnvelope"
                v-model:show-id-column="boundShowIdColumn"
                v-model:sample-max-points="boundSampleMaxPoints"
                :selected-proto-id="protoSourcesStore.selectorSelectedSeriesId"
                :selected-proto-label="selectedProtoLabel"
                :all-timeseries="allTimeseries"
                :feature-labels="featureLabels"
                :default-features="protoTimeseriesStore.defaultVisibleFeatures"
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
      :default-features="protoTimeseriesStore.defaultVisibleFeatures"
      :visible-features="boundVisibleFeatures"
      :grid-columns="boundGridColumns"
      :plot-size="boundPlotSize"
      :sample-max-points="boundSampleMaxPoints"
      :show-id-column="boundShowIdColumn"
      @update:visible-features="boundVisibleFeatures = $event"
      @update:grid-columns="boundGridColumns = $event"
      @update:plot-size="boundPlotSize = $event"
      @update:sample-max-points="boundSampleMaxPoints = $event"
      @update:show-id-column="boundShowIdColumn = $event"
      @commit="persistDisplaySettings"
    />
  </div>
</template>

<script setup lang="ts">
import type { FeatureTimeseries, FeatureName, AnomalyInterval, EnvelopeMode } from '~/types/golden-data'
import type { AnomalyGroupItem } from '~/types/api'
import { useProtoSourcesStore } from '~/stores/protoSourcesStore'
import { DOMAIN_ICONS } from '~/composables/useNavigation'
import { useProtoTimeseriesStore } from '~/stores/protoTimeseriesStore'
import { invalidateProtoTimeseriesRequests } from '~/stores/protoTimeseriesStore'
import { useAlarmsStore } from '~/stores/alarmsStore'
import { useAppStore } from '~/stores/appStore'
import { useFrequencyStore } from '~/stores/frequencyStore'
import { protoFrequencySeriesId } from '~/utils/protoHash'
import { provideChatContext } from '~/composables/useChatContext'
import { buildProtoTimeseriesContribution, buildTimeseriesSummary } from '~/utils/chatContext'
import type { FeatureToggleDefinition } from '~/components/shared/DisplaySettingsDialog.vue'
import { useDisplaySettings } from '~/composables/useDisplaySettings'
import { buildProtocolItems } from '~/utils/protocol'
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
  selectorProto,
  selectorSort,
} from '~/utils/selector-consumer'

definePageMeta({
  title: 'Protocols',
})

const route = useRoute()
const appStore = useAppStore()
const protoSourcesStore = useProtoSourcesStore()
const protoTimeseriesStore = useProtoTimeseriesStore()
const alarmsStore = useAlarmsStore()
const frequencyStore = useFrequencyStore()
const initialDataLoading = ref(true)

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

/**
 * Detection module whose frequency profiles this page inspects.
 */
const FREQUENCY_MODULE = 'proto_traffic' as const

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
  storageKey: 'proto-timeseries:displaySettings',
  columnDefaults: {},
  featureToggleDefaults: { rhythmVisible: true, windowsVisible: false, forecastVisible: true },
})

const initialProtoId = computed(() => (route.query.proto as string) ?? '')
const initialAlarmGroup = computed(() => (route.query.alarmGroup as string) ?? '')
const initialAlarmProtoId = computed(() => (route.query.alarmProtoId as string) ?? '')
if (initialProtoId.value) {
  protoSourcesStore.selectProto(initialProtoId.value)
  protoSourcesStore.selectSelectorSeries(initialProtoId.value)
}

const FEATURE_LABELS: Record<string, string> = {
  proto_conn_count: 'Conn Count',
  proto_total_packets: 'Total Packets',
  proto_total_volume: 'Total Volume',
  proto_unique_src_mac: 'Unique Src MAC',
  proto_unique_dst_mac: 'Unique Dst MAC',
  proto_unique_mac_pairs: 'Unique MAC Pairs',
  proto_mean_packets_per_conn: 'Mean Packets/Conn',
  proto_mean_volume_per_conn: 'Mean Volume/Conn',
  proto_mean_packet_size: 'Mean Packet Size',
  proto_std_packet_size: 'Std Packet Size',
}

const featureLabels = computed<Record<FeatureName, string>>(() => {
  return FEATURE_LABELS as Record<FeatureName, string>
})

const lastFetchParams = ref(appStore.freshApiTimeParams())
const chartTimeRange = ref(appStore.freshApiTimeParams())

const boundVisibleFeatures = computed<FeatureName[]>({
  get: () => protoTimeseriesStore.visibleFeatures as FeatureName[],
  set: (val: FeatureName[]) => protoTimeseriesStore.setVisibleFeatures(val),
})

function revealFeature(feature: string): void {
  if (boundVisibleFeatures.value.includes(feature as FeatureName)) return
  boundVisibleFeatures.value = [...boundVisibleFeatures.value, feature as FeatureName]
}

const boundGridColumns = computed<number>({
  get: () => protoTimeseriesStore.gridColumns,
  set: (val: number) => protoTimeseriesStore.setGridColumns(val),
})

const boundPlotSize = computed<string>({
  get: () => protoTimeseriesStore.plotSize,
  set: (val: string) => protoTimeseriesStore.setPlotSize(val),
})

const boundShowEnvelope = computed<EnvelopeMode>({
  get: () => protoTimeseriesStore.showEnvelope,
  set: (val: EnvelopeMode) => protoTimeseriesStore.setShowEnvelope(val),
})

const boundShowIdColumn = computed<boolean>({
  get: () => protoSourcesStore.showIdColumn,
  set: (val: boolean) => protoSourcesStore.setShowIdColumn(val),
})
const boundSampleMaxPoints = computed<number>({
  get: () => protoTimeseriesStore.sampleMaxPoints,
  set: (val: number) => {
    protoTimeseriesStore.setSampleMaxPoints(val)
    void softReload()
  },
})

const boundShowSilentProfiled = computed<boolean>({
  get: () => protoTimeseriesStore.showSilentProfiled,
  set: (value: boolean) => {
    protoTimeseriesStore.setShowSilentProfiled(value)
    void protoSourcesStore.setSelectorQuery({ include_silent_profiled: value }).then(() => {
      if (protoSourcesStore.selectorSelectedSeriesId) return loadSelection()
    })
  },
})

const allTimeseries = computed<FeatureTimeseries[]>(() => {
  const plotData = protoTimeseriesStore.visiblePlotData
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
  return protoTimeseriesStore.anomalyIntervals.map((item) => ({
    start: item.start_timestamp,
    end: item.end_timestamp,
    label: item.anomaly_type ?? undefined,
  }))
})

const selectedAlarmGroupId = ref<string | null>(null)
/** First producer summary of the selected group; port-collapse members may differ from the selected key. */
const selectedAlarmSummary = computed(() => {
  const evidence = protoSourcesStore.selectorAlarmPage?.items
  if (!evidence || !selectedAlarmGroupId.value) return undefined
  return evidence.find((item) => item.group_id === selectedAlarmGroupId.value)
})
const selectedAlarmAffectedFeatures = computed<string[]>(() => selectedAlarmSummary.value?.features ?? [])
watch(
  selectedAlarmAffectedFeatures,
  (features) => {
    if (features.length === 0) return
    features.forEach(revealFeature)
  },
  { immediate: true },
)
const selectedAlarmRhythmAnomaly = computed<boolean>(() => selectedAlarmSummary.value?.rhythm_anomaly ?? false)
const selectedSeriesAlarmBadge = computed(() => selectorBadge(protoSourcesStore.selectorAlarmPage?.badge))
const selectorProtos = computed(() => (protoSourcesStore.selectorPage?.items ?? []).map(selectorProto))

/**
 * Ensure the selected group is available for scoping.
 *
 * Groups inside the loaded first page need no request. Otherwise exactly one
 * bounded read by ID is made and kept page-locally; the shared Alarms store
 * state is never modified. Stale results (selection changed, newer request,
 * window reload, unmount) are dropped. A 404 or failed read leaves the group
 * unresolved, so the scope fails closed instead of substituting other groups.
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
  const changed = JSON.stringify(protoSourcesStore.selectorQuery.alarm_group_ids) !== JSON.stringify(patch.alarm_group_ids)
    || protoSourcesStore.selectorQuery.alarm_group_id !== patch.alarm_group_id
  if (changed) await protoSourcesStore.setSelectorQuery(patch)
  if (
    !unmounted
    && selectedAlarmGroupId.value === requested
    && protoSourcesStore.selectorSelectedSeriesId
    && protoSourcesStore.selectorDetail
  ) {
    await protoSourcesStore.loadSelectorAlarmPage(0, 100)
  }
}

function onSelectorQuery(query: { q: string }): void {
  void protoSourcesStore.setSelectorQuery(query)
}

function loadAlarmPage(offset: number): void {
  void protoSourcesStore.loadSelectorAlarmPage(offset, protoSourcesStore.selectorAlarmPage?.limit ?? 100)
}

function onPageRequest(request: { offset: number; limit: number; sortBy?: string; descending?: boolean }): void {
  const sort = selectorSort(request.sortBy, 'proto_traffic')
  const direction = request.descending ? 'desc' : 'asc'
  if (protoSourcesStore.selectorQuery.sort !== sort || protoSourcesStore.selectorQuery.direction !== direction) {
    void protoSourcesStore.setSelectorQuery({ sort, direction }).then(() => protoSourcesStore.loadSelectorPage(0, request.limit))
  } else {
    void protoSourcesStore.loadSelectorPage(request.offset, request.limit)
  }
}

/**
 * Request metrics/overlays for one validated selection and window (the window the exact
 * detail was validated for, not `lastFetchParams`). Same-identity error preservation is
 * owned by the store via `preserveOnError`; the page does not merge.
 */
async function loadSelectedPlots(
  selected: string,
  start: string,
  stop: string,
  preserveExistingData = false,
): Promise<void> {
  // No new request may start after the page is gone or once the selection changed.
  if (unmounted || protoSourcesStore.selectorSelectedSeriesId !== selected) return
  const plottingId = protoSourcesStore.selectorDetail?.item.timeseries_id ?? selected
  await Promise.allSettled([
    protoTimeseriesStore.fetchAllForProto(plottingId, start, stop, { preserveOnError: preserveExistingData }),
    // Same identity the lane gate derives (`frequencySeriesId`): the producer plotting ID.
    frequencyStore.fetchProfile(protoFrequencySeriesId(plottingId), FREQUENCY_MODULE),
  ])
  // A stale continuation must not clear a NEWER selection's charts; only an emptied selection
  // (or a page that was left while the request was in flight) clears.
  if (unmounted || protoSourcesStore.selectorSelectedSeriesId === null) {
    protoTimeseriesStore.plotData = {}
    protoTimeseriesStore.anomalyIntervals = []
    frequencyStore.clear()
  }
}

/** Bumped whenever the page changes or clears the selected key, so an in-flight load is never shared across selections. */
let selectionEpoch = 0
let selectionInflight: { key: string; promise: Promise<void> } | null = null

/** Identical selection loads (same epoch, key, window and alarm scope) share one in-flight execution. */
function loadSelection(preserveExistingData = false): Promise<void> {
  const selectedId = protoSourcesStore.selectorSelectedSeriesId
  if (!selectedId || unmounted) return Promise.resolve()
  const query = protoSourcesStore.selectorQuery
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
  const windowAtStart = `${protoSourcesStore.selectorQuery.start}|${protoSourcesStore.selectorQuery.stop}`
  // The store clears detail on selection/window change, so a matching cached detail is current for this window.
  const detailCached = isSelectorDetailCurrent(protoSourcesStore) && !protoSourcesStore.selectorDetailError
  if (!detailCached) {
    await loadSelectorDetail(protoSourcesStore, { awaitAlarmPage: false })
  } else if (
    (!protoSourcesStore.selectorAlarmPage || protoSourcesStore.selectorAlarmPageError)
    && !protoSourcesStore.selectorAlarmPageLoading
  ) {
    void protoSourcesStore.loadSelectorAlarmPage(0, 100)
  }
  // Metrics depend only on the exact detail (the alarm page is not awaited), for the same
  // epoch (A->B->A bumps it), selection and window.
  if (
    unmounted
    || selectionEpoch !== epochAtStart
    || `${protoSourcesStore.selectorQuery.start}|${protoSourcesStore.selectorQuery.stop}` !== windowAtStart
    || protoSourcesStore.selectorSelectedSeriesId !== selectedId
    || protoSourcesStore.selectorDetailError
    || !isSelectorDetailCurrent(protoSourcesStore)
  ) return
  protoSourcesStore.selectProto(selectedId)
  const { start, stop } = protoSourcesStore.selectorQuery
  await loadSelectedPlots(selectedId, start, stop, preserveExistingData)
}

watch(selectedAlarmGroupId, () => {
  if (!unmounted && !initialDataLoading.value) void updateAlarmScope()
})
watch(() => alarmsStore.groups, () => {
  if (!unmounted && !initialDataLoading.value) void updateAlarmScope()
})

const alarmGroupOptions = computed(() => {
  return mergeScopeGroups(alarmsStore.groups, explicitGroup.value).map((g) => ({
    label: `${g.primary_type} (${buildProtocolItems(g.series_ids, g.protocols ?? []).length} protocols)`,
    value: g.id,
  }))
})

const selectedProtoLabel = computed(() => {
  const item = protoSourcesStore.selectorDetail?.item
    ?? protoSourcesStore.selectorPage?.items.find((row) => row.series_id === protoSourcesStore.selectorSelectedSeriesId)
  return item?.protocol || item?.series_display || item?.series_id || null
})

/**
 * Identifier the frequency detector keys the selected protocol by.
 *
 * The page selects a READABLE protocol stack (API-011 made
 * `/timeseries/proto/ids` return e.g. `"Ethernet:LLDP"` as the row id),
 * but `proto_traffic` frequency profiles are persisted under a stable
 * hash of that stack. Unlike `/anomalies/proto/intervals`, the
 * frequency endpoint matches `series_id` verbatim and does no
 * translation, so the readable stack must be hashed here — otherwise
 * every protocol reports "No profile" while 15 profiles exist.
 */
const frequencySeriesId = computed<string | null>(() => {
  const id = protoSourcesStore.selectorDetail?.item.timeseries_id ?? protoSourcesStore.selectorSelectedSeriesId
  return id ? protoFrequencySeriesId(id) : null
})

/**
 * Arrival timestamps for the RHYTHM lane markers.
 *
 * Reuses the packet series already loaded for the feature grid, so the
 * lane introduces no second timeseries request. Buckets with no packets
 * are not arrivals and are filtered out.
 */
const arrivalTimes = computed<string[]>(() => {
  const data = protoTimeseriesStore.plotData['proto_total_packets']
  if (!data) return []
  return data.filter((p) => (p.value ?? 0) > 0).map((p) => p.time)
})

async function loadInitialData(): Promise<void> {
  initialDataLoading.value = true
  const params = appStore.freshApiTimeParams()
  lastFetchParams.value = params
  chartTimeRange.value = params
  const { start, stop } = params

  await Promise.allSettled([
    protoTimeseriesStore.fetchFeatures(),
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
    include_silent_profiled: protoTimeseriesStore.showSilentProfiled,
    ...currentAlarmScope(),
  }
  const queryChanged = Object.entries(query).some(([key, value]) =>
    JSON.stringify(protoSourcesStore.selectorQuery[key as keyof typeof protoSourcesStore.selectorQuery]) !== JSON.stringify(value),
  )
  await protoSourcesStore.setSelectorQuery(query)
  if (unmounted) return
  if (!queryChanged) await protoSourcesStore.refreshSelectorPage()
  if (
    !unmounted
    && protoSourcesStore.selectorSelectedSeriesId
    && !protoSourcesStore.selectorDetail
    && !protoSourcesStore.selectorDetailError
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
  if (!unmounted && protoSourcesStore.selectorSelectedSeriesId) await loadSelection()
}

function retryReads(): void {
  if (explicitGroupError.value) void updateAlarmScope()
  else if (protoSourcesStore.selectorPageError) void protoSourcesStore.refreshSelectorPage()
  else if (protoSourcesStore.selectorAlarmPageError) {
    void protoSourcesStore.loadSelectorAlarmPage(protoSourcesStore.selectorAlarmPage?.offset ?? 0, protoSourcesStore.selectorAlarmPage?.limit ?? 100)
  } else if (protoSourcesStore.selectorDetailError && protoSourcesStore.selectorSelectedSeriesId) void loadSelection()
  else void reload()
}

function dismissError(): void {
  explicitGroupError.value = null
  protoSourcesStore.selectorPageError = null
  protoSourcesStore.selectorDetailError = null
  protoSourcesStore.selectorAlarmPageError = null
  protoTimeseriesStore.error = null
}

async function onProtoSelect(protoItem: { id: string } | null): Promise<void> {
  if (unmounted) return
  if (protoItem) {
    const previousId = protoSourcesStore.selectorSelectedSeriesId
    protoSourcesStore.selectProto(protoItem.id)
    protoSourcesStore.selectSelectorSeries(protoItem.id)
    // Same-ID click keeps cached detail, alarms, charts and the current page; only a real change resets them.
    if (previousId !== protoItem.id) {
      selectionEpoch += 1
      invalidateProtoTimeseriesRequests()
      protoTimeseriesStore.plotData = {}
      protoTimeseriesStore.anomalyIntervals = []
      frequencyStore.clear()
      await protoSourcesStore.setSelectorQuery({ q: '' })
    }
    // A newer selection (or deliberate deselection) owns the page now; do not relaunch for this one.
    if (unmounted || protoSourcesStore.selectorSelectedSeriesId !== protoItem.id) return
    await loadSelection()
  } else {
    selectionEpoch += 1
    invalidateProtoTimeseriesRequests()
    protoSourcesStore.selectProto(null)
    protoSourcesStore.selectSelectorSeries(null)
    protoTimeseriesStore.plotData = {}
    protoTimeseriesStore.anomalyIntervals = []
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
    include_silent_profiled: protoTimeseriesStore.showSilentProfiled,
    ...currentAlarmScope(),
  }
  const nonWindowChanged = Object.entries(patch).some(([key, value]) =>
    key !== 'start' && key !== 'stop'
      && JSON.stringify(protoSourcesStore.selectorQuery[key as keyof typeof protoSourcesStore.selectorQuery]) !== JSON.stringify(value),
  )
  const changed = Object.entries(patch).some(([key, value]) =>
    JSON.stringify(protoSourcesStore.selectorQuery[key as keyof typeof protoSourcesStore.selectorQuery]) !== JSON.stringify(value),
  )
  const rollingWindow = liveWindow && !nonWindowChanged
    && isEquivalentRollingSelectorWindow(protoSourcesStore, start, stop)
  // A request for the previous window must never apply once the window moves (manual or poll).
  if (protoSourcesStore.selectorQuery.start !== start || protoSourcesStore.selectorQuery.stop !== stop) {
    invalidateProtoTimeseriesRequests()
  }
  if (rollingWindow) await refreshSelectorWindow(protoSourcesStore, start, stop)
  else await protoSourcesStore.setSelectorQuery(patch)
  if (!isCurrentWindowIntent(intent, liveWindow)) return
  if (!changed) await protoSourcesStore.refreshSelectorPage()
  if (isCurrentWindowIntent(intent, liveWindow) && protoSourcesStore.selectorSelectedSeriesId) await loadSelection(rollingWindow)
}

function onTimeUpdate(): void {
  softReload()
}

async function pollLiveData(): Promise<void> {
  if (protoTimeseriesStore.isLoading) return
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
    if (unmounted || deepLinkApplied.value) return
    if (groups.length === 0) return
    if (!initialAlarmGroup.value && !initialAlarmProtoId.value) {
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

    if (initialAlarmProtoId.value) {
      const match = groups.find(
        (g) =>
          g.series_ids.includes(initialAlarmProtoId.value) || (g.protocols ?? []).includes(initialAlarmProtoId.value),
      )
      if (match) {
        selectedAlarmGroupId.value = match.id
        deepLinkApplied.value = true
      }
    }
  },
  { immediate: true },
)

const router = useRouter()
watch(selectedAlarmGroupId, (val, prev) => {
  if (prev != null && val == null && (route.query.alarmGroup || route.query.alarmProtoId)) {
    const cleaned = { ...route.query }
    delete cleaned.alarmGroup
    delete cleaned.alarmProtoId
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
 * and Protocols pages alike. Clearing on unmount keeps a stale
 * `proto_traffic` profile from being the store's content while another
 * page's lane mounts, and stops an in-flight request from landing after
 * the page is gone.
 */
onUnmounted(() => {
  unmounted = true
  invalidateProtoTimeseriesRequests()
  frequencyStore.clear()
})

onBeforeUnmount(() => {
  protoSourcesStore.cancelSelectorPage()
})

provideChatContext(() => {
  const contrib = buildProtoTimeseriesContribution({
    protos: selectorProtos.value.map((p) => ({
      id: p.id,
      label: p.protocol || p.id,
      isAnomalous: p.state === 'anomaly',
    })),
    selectedProto: protoSourcesStore.selectorSelectedSeriesId
      ? { id: protoSourcesStore.selectorSelectedSeriesId, label: selectedProtoLabel.value ?? protoSourcesStore.selectorSelectedSeriesId }
      : null,
    filters: {
      alarm_group_id: selectedAlarmGroupId.value ?? null,
    },
    totalProtos: protoSourcesStore.selectorPage?.total ?? 0,
  })

  if (protoSourcesStore.selectorSelectedSeriesId) {
    const summaryTable = buildTimeseriesSummary({
      seriesId: protoSourcesStore.selectorDetail?.item.timeseries_id ?? protoSourcesStore.selectorSelectedSeriesId,
      plotData: protoTimeseriesStore.visiblePlotData,
      featureLabels: FEATURE_LABELS,
    })
    contrib.visible_data = [...(contrib.visible_data ?? []), ...summaryTable]
  }

  return contrib
})
</script>

<style scoped lang="scss">
.proto-timeseries-page {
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

.proto-timeseries-splitter {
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
