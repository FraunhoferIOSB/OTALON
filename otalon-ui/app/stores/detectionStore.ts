import { defineStore } from 'pinia'

import { useApi, type ApiError, type ApiErrorDetailObject } from '~/composables/useApi'
import type {
  BoundReviewEventsPage,
  BoundReviewGlobalSummary,
  BoundReviewGroupSummary,
  BoundReviewGroupsPage,
  BoundReviewQuery,
  BoundReviewSeriesDetail,
  BoundReviewSeriesPage,
  BoundReviewSelection,
} from '~/types/api'
import { operationErrorMessage } from '~/utils/permissions'

export interface DetectionModule {
  module: string
  state: string
  detection_mode: string
  bounds_series_count: number
  no_bounds_count: number
  no_bounds_event_count?: number
  no_bounds_series_count?: number
  frequency_profile_count: number
  last_training: string | null
  schema_version: string
  schema_compatible: boolean
  classification_state?: string
  bounds_state?: string
  frequency_state?: string
}

export interface BoundReviewBounds {
  lower_bounds: Record<string, number | null>
  upper_bounds: Record<string, number | null>
}

export interface BoundReviewTimelineEvent {
  ts: string
  type: string
  features: string[]
}

export interface BoundReviewItem {
  module: string
  series_id: string
  series_display?: string | null
  available_features?: string[]
  feature: string | null
  state: string
  current_bounds: BoundReviewBounds
  lower: number | null
  upper: number | null
  violation_count: number
  last_event: string | null
  affected_features: string[]
  timeline: string[]
  ok: boolean
  timeline_events?: BoundReviewTimelineEvent[]
  latest_event_ts?: string | null
  latest_event_type?: string | null
  event_count?: number
  nobounds_count?: number
  has_bounds?: boolean
  last_trained_at?: string | null
}

export interface BoundsEnvelope {
  lower_bounds: Record<string, number | null>
  upper_bounds: Record<string, number | null>
}

export interface BoundsCorrectionPreview {
  preview_id?: string
  before: BoundsEnvelope
  after: BoundsEnvelope
  affected_features: string[]
  action: 'expand' | 'replace' | 'create'
  raw: Record<string, unknown>
}

export interface BoundSuggestionFeature {
  evidence_count: number
  lower_rationale: string
  upper_rationale: string
}

export interface BoundSuggestionResponse {
  module: string
  series_id: string
  action: 'expand' | 'replace' | 'create'
  status: 'available' | 'partial' | 'unavailable'
  window_from: string
  window_to: string
  evidence_count: number
  current: BoundsEnvelope
  proposed: BoundsEnvelope
  rationale: Record<string, BoundSuggestionFeature>
  message: string
}

/**
 * Strict, half-open ``[from, to)`` UTC event window used by Bound Review reads
 * and the feature chart. Both boundaries are ISO-8601 UTC strings (``Z``).
 */
export interface BoundReviewWindow {
  from?: string
  to?: string
}

function toEnvelope(value: unknown): BoundsEnvelope {
  const record = (value ?? {}) as Record<string, unknown>
  const lower = (record.lower_bounds ?? {}) as Record<string, number | null>
  const upper = (record.upper_bounds ?? {}) as Record<string, number | null>
  return { lower_bounds: { ...lower }, upper_bounds: { ...upper } }
}

export interface ArtifactManifestItem {
  artifact: string
  status: string
  [key: string]: unknown
}

export interface TimeseriesBoundPoint {
  time: string
  value: number | null
  value_min: number | null
  value_max: number | null
  lower_bound: number | null
  upper_bound: number | null
  violation_low: boolean
  violation_high: boolean
}

export type TimeRangeKey = '1h' | '6h' | '24h' | '7d' | 'All'

export interface TrainingInterval {
  start: string
  end: string
}

export interface LabelSource {
  filename: string
  worker_path: string
  size_bytes: number
  label_count: number
}

export interface LabelSourceList {
  items: LabelSource[]
  invalid_file_count: number
  warning: string | null
}

export type RetrainState = 'idle' | 'queued' | 'running' | 'publishing' | 'succeeded' | 'failed'

export interface RetrainStatus {
  state: RetrainState
  busy: boolean
  job_ref: string | null
  error: string | null
  scope?: 'bounds' | 'ml' | null
  window_start?: string | null
  window_stop?: string | null
  started_at?: string | null
  finished_at?: string | null
  intervals?: [string, string][]
}

export interface TrainingWindowStatus {
  state: RetrainState
  busy: boolean
  windowStart: string | null
  windowStop: string | null
  startedAt: string | null
  finishedAt: string | null
  intervals: [string, string][]
}

const TERMINAL_RETRAIN_STATES: ReadonlySet<RetrainState> = new Set<RetrainState>(['idle', 'succeeded', 'failed'])

const RANGE_HOURS: Record<TimeRangeKey, number | null> = {
  '1h': 1,
  '6h': 6,
  '24h': 24,
  '7d': 24 * 7,
  All: null,
}

export function rangeToSince(range: TimeRangeKey, now: number = Date.now()): string | undefined {
  const hours = RANGE_HOURS[range]
  if (hours === null) return undefined
  return new Date(now - hours * 3600000).toISOString()
}

export function rangeToWindow(range: TimeRangeKey, now: number = Date.now()): { start: string; stop: string } {
  const hours = RANGE_HOURS[range] ?? 24 * 30
  const stop = new Date(now)
  const start = new Date(now - hours * 3600000)
  const fmt = (d: Date): string => d.toISOString().slice(0, 19).replace('T', ' ')
  return { start: fmt(start), stop: fmt(stop) }
}

const labels: Record<string, string> = {
  conn: 'Connections',
  mac_traffic: 'Assets',
  proto_traffic: 'Protocols',
}

export function friendlyModuleLabel(module: string): string {
  return labels[module] ?? module
}

export function friendlyReadinessLabel(state: string): string {
  return state.replace('-', ' ')
}

export const useDetectionStore = defineStore('detection', {
  state: () => ({
    modules: [] as DetectionModule[],
    livePollIntervalSeconds: 5,
    bounds: [] as BoundReviewItem[],
    artifacts: [] as ArtifactManifestItem[],
    baselines: [] as Record<string, unknown>[],
    labelSources: [] as LabelSource[],
    labelSourceWarning: null as string | null,
    labelSourcesLoaded: false,
    loading: false,
    error: null as string | null,
    activeTrainingJob: null as { id: number; display_id: string } | null,
    trainingStatus: {
      bounds: null as TrainingWindowStatus | null,
      ml: null as TrainingWindowStatus | null,
    },
    lastCompletedTraining: {
      bounds: null as TrainingWindowStatus | null,
      ml: null as TrainingWindowStatus | null,
    },
    trainingError: null as string | null,
    retrainCooldownUntil: null as number | null,
    retrainCooldownTick: 0,
    boundsRequest: null as Promise<void> | null,
    boundsError: null as string | null,
    boundsSeq: 0,
    boundedReviewMode: 'flat' as 'flat' | 'groups',
    boundedReviewQuery: {
      sort: 'state',
      direction: 'asc',
      limit: 50,
      offset: 0,
    } as BoundReviewQuery,
    boundedReviewPage: null as BoundReviewSeriesPage | null,
    boundedReviewPageLoading: false,
    boundedReviewPageError: null as string | null,
    boundedReviewSummary: null as BoundReviewGlobalSummary | null,
    boundedReviewSummaryLoading: false,
    boundedReviewSummaryError: null as string | null,
    boundedReviewGroups: null as BoundReviewGroupsPage | null,
    boundedReviewGroupsOffset: 0,
    boundedReviewGroupsLoading: false,
    boundedReviewGroupsError: null as string | null,
    boundedReviewChildGroup: null as BoundReviewGroupSummary | null,
    boundedReviewChildPage: null as BoundReviewSeriesPage | null,
    boundedReviewChildOffset: 0,
    boundedReviewChildLoading: false,
    boundedReviewChildError: null as string | null,
    boundedReviewSelection: null as BoundReviewSelection | null,
    boundedReviewDetail: null as BoundReviewSeriesDetail | null,
    boundedReviewDetailLoading: false,
    boundedReviewDetailError: null as string | null,
    boundedReviewEvents: null as BoundReviewEventsPage | null,
    boundedReviewEventsLoading: false,
    boundedReviewEventsError: null as string | null,
    boundedReviewQueryRevision: 0,
    boundedReviewWindowRevision: 0,
    boundedReviewModeRevision: 0,
    boundedReviewSelectionRevision: 0,
    boundedReviewSummarySeq: 0,
    boundedReviewSummaryRevision: 0,
    boundedReviewPageSeq: 0,
    boundedReviewGroupsSeq: 0,
    boundedReviewChildSeq: 0,
    boundedReviewDetailSeq: 0,
    boundedReviewEventsSeq: 0,
  }),
  getters: {
    totalNoBounds: (state): number =>
      state.modules.reduce((total, item) => total + (item.no_bounds_series_count ?? item.no_bounds_count), 0),
    trainingBusy: (state): boolean => state.activeTrainingJob !== null,
    boundsTrainingStatus: (state): TrainingWindowStatus | null => state.trainingStatus.bounds,
    classifierTrainingStatus: (state): TrainingWindowStatus | null => state.trainingStatus.ml,
    lastBoundsTraining: (state): TrainingWindowStatus | null => state.lastCompletedTraining.bounds,
    lastClassifierTraining: (state): TrainingWindowStatus | null => state.lastCompletedTraining.ml,
    retrainCooldownRemainingSeconds: (state): number => {
      void state.retrainCooldownTick
      if (state.retrainCooldownUntil === null) return 0
      return Math.max(0, Math.ceil((state.retrainCooldownUntil - Date.now()) / 1000))
    },
    retrainCooldownActive(): boolean {
      return this.retrainCooldownRemainingSeconds > 0
    },
    boundedReviewVisibleRows: (state): BoundReviewSeriesPage['items'] =>
      state.boundedReviewQuery.states?.length === 0 ? [] : (state.boundedReviewPage?.items ?? []),
    boundedReviewVisibleGroups: (state): BoundReviewGroupsPage['items'] =>
      state.boundedReviewQuery.states?.length === 0 ? [] : (state.boundedReviewGroups?.items ?? []),
    boundedReviewFeatureEventCounts: (state): Record<string, number> =>
      state.boundedReviewDetail?.feature_event_counts ?? {},
  },
  actions: {
    async refreshReadiness(): Promise<void> {
      const readiness = await useApi().get<{ modules: DetectionModule[]; live_poll_interval_seconds?: number }>(
        '/api/v1/operations/detection/readiness',
      )
      this.modules = readiness.modules
      this.livePollIntervalSeconds = readiness.live_poll_interval_seconds ?? 5
    },
    async load(boundParams: Record<string, unknown> = {}): Promise<void> {
      const api = useApi()
      this.loading = true
      this.error = null
      try {
        const [readiness, artifacts, baselines] = await Promise.all([
          api.get<{ modules: DetectionModule[]; live_poll_interval_seconds?: number }>(
            '/api/v1/operations/detection/readiness',
          ),
          api.get<{ items: ArtifactManifestItem[] }>('/api/v1/operations/detection/artifacts'),
          api.get<Record<string, unknown>[]>('/api/v1/baselines'),
          this.filterBounds(boundParams),
        ])
        this.modules = readiness.modules
        this.livePollIntervalSeconds = readiness.live_poll_interval_seconds ?? 5
        this.artifacts = artifacts.items
        this.baselines = baselines
        try {
          await this.loadLabelSources()
        } catch (error: unknown) {
          this.labelSourceWarning = error instanceof Error ? error.message : 'Label sources could not be loaded.'
        }
      } catch (error: unknown) {
        this.error = operationErrorMessage(error, 'Detection data could not be loaded')
      } finally {
        this.loading = false
      }
    },
    /** Load page metadata without invoking the legacy unbounded bounds read. */
    async loadMetadata(): Promise<void> {
      const api = useApi()
      this.loading = true
      this.error = null
      try {
        const [readiness, artifacts, baselines] = await Promise.all([
          api.get<{ modules: DetectionModule[]; live_poll_interval_seconds?: number }>(
            '/api/v1/operations/detection/readiness',
          ),
          api.get<{ items: ArtifactManifestItem[] }>('/api/v1/operations/detection/artifacts'),
          api.get<Record<string, unknown>[]>('/api/v1/baselines'),
        ])
        this.modules = readiness.modules
        this.livePollIntervalSeconds = readiness.live_poll_interval_seconds ?? 5
        this.artifacts = artifacts.items
        this.baselines = baselines
        try {
          await this.loadLabelSources()
        } catch (error: unknown) {
          this.labelSourceWarning = error instanceof Error ? error.message : 'Label sources could not be loaded.'
        }
      } catch (error: unknown) {
        this.error = operationErrorMessage(error, 'Detection data could not be loaded')
      } finally {
        this.loading = false
      }
    },
    async loadLabelSources(): Promise<LabelSourceList> {
      const response = await useApi().get<LabelSourceList>('/api/v1/training/label-sources')
      const normalized: LabelSourceList = {
        items: Array.isArray(response.items) ? response.items : [],
        invalid_file_count: Number(response.invalid_file_count ?? 0),
        warning: typeof response.warning === 'string' ? response.warning : null,
      }
      this.labelSources = normalized.items
      this.labelSourceWarning = normalized.warning
      this.labelSourcesLoaded = true
      return normalized
    },
    async uploadLabelSource(filename: string, content: string): Promise<LabelSource> {
      const source = await useApi().post<LabelSource>('/api/v1/training/label-sources/upload', { filename, content })
      await this.loadLabelSources()
      return source
    },
    async filterBounds(params: Record<string, unknown>): Promise<void> {
      const seq = ++this.boundsSeq
      const clean: Record<string, unknown> = {}
      for (const [key, value] of Object.entries(params)) {
        if (value !== null && value !== undefined && value !== '') clean[key] = value
      }
      const request = useApi()
        .get<{ items: BoundReviewItem[] }>('/api/v1/operations/bounds', clean)
        .then((response) => {
          if (seq !== this.boundsSeq) return
          this.bounds = response.items
          this.boundsError = null
        })
        .catch((error: unknown) => {
          if (seq !== this.boundsSeq) return
          this.boundsError = (error as ApiError).message ?? 'Bound review could not be loaded'
        })
      this.boundsRequest = request
      try {
        await request
      } finally {
        if (this.boundsRequest === request) this.boundsRequest = null
      }
    },
    /** Update bounded-view filters, invalidate dependent reads, and refresh the active view. */
    async setBoundedReviewQuery(patch: Partial<BoundReviewQuery>): Promise<void> {
      const previous = this.boundedReviewQuery
      const next = { ...previous, ...patch }
      if (patch.states !== undefined) next.states = [...patch.states]
      if (next.sort === undefined) next.sort = 'state'
      if (next.direction === undefined) next.direction = 'asc'
      if (next.limit === undefined) next.limit = 50
      if (next.offset === undefined) next.offset = 0
      const changed = (key: keyof BoundReviewQuery): boolean => {
        const left = previous[key]
        const right = next[key]
        return Array.isArray(left) && Array.isArray(right)
          ? left.length !== right.length || left.some((value, index) => value !== right[index])
          : left !== right
      }
      const effectiveWindowChanged =
        (previous.from ?? previous.since) !== (next.from ?? next.since) || changed('to')
      const windowChanged = changed('from') || changed('since') || changed('to')
      const filterChanged =
        changed('module') || changed('states') || effectiveWindowChanged || changed('q') ||
        changed('sort') || changed('direction') || changed('limit')
      if (!filterChanged && !changed('offset')) return
      if (filterChanged) next.offset = 0
      this.boundedReviewQuery = next
      this.boundedReviewQueryRevision += 1
      const summaryKeyChanged = changed('module') || changed('q') || windowChanged
      const summaryNeeded =
        summaryKeyChanged || (this.boundedReviewSummary === null && !this.boundedReviewSummaryLoading)
      if (summaryKeyChanged) {
        this.boundedReviewSummarySeq += 1
        this.boundedReviewSummaryRevision += 1
        this.boundedReviewSummaryLoading = false
      }
      if (summaryNeeded) this.boundedReviewSummaryError = null
      this.boundedReviewGroupsOffset = 0
      this.boundedReviewChildOffset = 0
      this.boundedReviewPageSeq += 1
      this.boundedReviewGroupsSeq += 1
      this.boundedReviewChildSeq += 1
      this.boundedReviewPageLoading = false
      this.boundedReviewGroupsLoading = false
      this.boundedReviewChildLoading = false
      this.boundedReviewPageError = null
      this.boundedReviewGroupsError = null
      this.boundedReviewChildError = null
      this.boundedReviewPage = null
      this.boundedReviewGroups = null
      this.boundedReviewChildGroup = null
      this.boundedReviewChildPage = null
      if (windowChanged) {
        this.boundedReviewWindowRevision += 1
        this.boundedReviewDetailSeq += 1
        this.boundedReviewEventsSeq += 1
        this.boundedReviewDetailLoading = false
        this.boundedReviewEventsLoading = false
        this.boundedReviewDetailError = null
        this.boundedReviewEventsError = null
        this.boundedReviewDetail = null
        this.boundedReviewEvents = null
      }
      if (windowChanged || changed('module')) {
        this.boundedReviewDetail = null
        this.boundedReviewEvents = null
        this.boundedReviewEventsError = null
        this.boundedReviewDetailError = null
        if (!windowChanged) {
          this.boundedReviewDetailSeq += 1
          this.boundedReviewEventsSeq += 1
          this.boundedReviewDetailLoading = false
          this.boundedReviewEventsLoading = false
        }
      }
      if (summaryNeeded) {
        await this.refreshBoundedReview()
        return
      }
      // Only states/sort/direction/limit/offset changed: refresh the active page/groups, not the global summary.
      if (next.states?.length === 0) return
      if (this.boundedReviewMode === 'groups') await this.loadBoundedReviewGroups(this.boundedReviewGroupsOffset)
      else await this.loadBoundedReviewPage(this.boundedReviewQuery.offset ?? 0)
    },
    /** Switching presentation mode invalidates only mode-dependent reads and keeps the exact selection. */
    async setBoundedReviewMode(mode: 'flat' | 'groups'): Promise<void> {
      if (this.boundedReviewMode === mode) return
      this.boundedReviewMode = mode
      this.boundedReviewModeRevision += 1
      this.boundedReviewSummarySeq += 1
      this.boundedReviewSummaryRevision += 1
      this.boundedReviewSummaryLoading = false
      this.boundedReviewSummaryError = null
      this.boundedReviewQuery = { ...this.boundedReviewQuery, offset: 0 }
      this.boundedReviewGroupsOffset = 0
      this.boundedReviewChildOffset = 0
      this.boundedReviewPageSeq += 1
      this.boundedReviewGroupsSeq += 1
      this.boundedReviewChildSeq += 1
      this.boundedReviewDetailSeq += 1
      this.boundedReviewEventsSeq += 1
      this.boundedReviewPageLoading = false
      this.boundedReviewGroupsLoading = false
      this.boundedReviewChildLoading = false
      this.boundedReviewDetailLoading = false
      this.boundedReviewEventsLoading = false
      this.boundedReviewPageError = null
      this.boundedReviewGroupsError = null
      this.boundedReviewChildError = null
      this.boundedReviewDetailError = null
      this.boundedReviewEventsError = null
      this.boundedReviewSummaryError = null
      this.boundedReviewPage = null
      this.boundedReviewGroups = null
      this.boundedReviewChildGroup = null
      this.boundedReviewChildPage = null
      await this.refreshBoundedReview()
    },
    /** Refresh global cards and exactly one active flat/group page; never loads children or detail eagerly. */
    async refreshBoundedReview(): Promise<void> {
      if (this.boundedReviewQuery.states?.length === 0) {
        this.boundedReviewPageSeq += 1
        this.boundedReviewGroupsSeq += 1
        this.boundedReviewChildSeq += 1
        this.boundedReviewPageLoading = false
        this.boundedReviewGroupsLoading = false
        this.boundedReviewChildLoading = false
        this.boundedReviewPageError = null
        this.boundedReviewGroupsError = null
        this.boundedReviewChildError = null
        this.boundedReviewPage = null
        this.boundedReviewGroups = null
        this.boundedReviewChildGroup = null
        this.boundedReviewChildPage = null
        const summary = this.loadBoundedReviewSummary()
        await summary
        return
      }
      const summary = this.loadBoundedReviewSummary()
      if (this.boundedReviewMode === 'groups') {
        await Promise.all([summary, this.loadBoundedReviewGroups(this.boundedReviewGroupsOffset)])
      } else {
        await Promise.all([summary, this.loadBoundedReviewPage(this.boundedReviewQuery.offset)])
      }
    },
    async loadBoundedReviewSummary(): Promise<void> {
      const seq = ++this.boundedReviewSummarySeq
      const summaryRevision = this.boundedReviewSummaryRevision
      const params = boundedReviewWindowParams(this.boundedReviewQuery)
      if (this.boundedReviewQuery.module) params.module = this.boundedReviewQuery.module
      if (this.boundedReviewQuery.q) params.q = this.boundedReviewQuery.q
      this.boundedReviewSummaryLoading = true
      try {
        const response = await useApi().get<BoundReviewGlobalSummary>('/api/v1/operations/bounds/summary', params)
        if (seq !== this.boundedReviewSummarySeq || summaryRevision !== this.boundedReviewSummaryRevision) return
        this.boundedReviewSummary = response
        this.boundedReviewSummaryError = null
      } catch (error: unknown) {
        if (seq !== this.boundedReviewSummarySeq || summaryRevision !== this.boundedReviewSummaryRevision) return
        this.boundedReviewSummaryError = (error as ApiError).message ?? 'Bound Review summary could not be loaded'
      } finally {
        if (seq === this.boundedReviewSummarySeq && summaryRevision === this.boundedReviewSummaryRevision) {
          this.boundedReviewSummaryLoading = false
        }
      }
    },
    async loadBoundedReviewPage(requestedOffset?: number): Promise<void> {
      if (this.boundedReviewQuery.states?.length === 0 || this.boundedReviewMode !== 'flat') return
      let offset = requestedOffset ?? this.boundedReviewQuery.offset ?? 0
      const seq = ++this.boundedReviewPageSeq
      const queryRevision = this.boundedReviewQueryRevision
      const modeRevision = this.boundedReviewModeRevision
      this.boundedReviewQuery.offset = offset
      this.boundedReviewPageLoading = true
      this.boundedReviewPageError = null
      const params = boundedReviewPageParams(this.boundedReviewQuery, offset)
      try {
        let response = await useApi().get<BoundReviewSeriesPage>('/api/v1/operations/bounds/page', params)
        if (!isBoundedReviewPageCurrent(this, seq, queryRevision, modeRevision, 'flat')) return
        if (offset > 0 && response.total > 0 && offset >= response.total) {
          offset = 0
          this.boundedReviewQuery.offset = 0
          response = await useApi().get<BoundReviewSeriesPage>(
            '/api/v1/operations/bounds/page',
            boundedReviewPageParams(this.boundedReviewQuery, 0),
          )
          if (!isBoundedReviewPageCurrent(this, seq, queryRevision, modeRevision, 'flat')) return
        }
        this.boundedReviewPage = response
        this.boundedReviewPageError = null
      } catch (error: unknown) {
        if (!isBoundedReviewPageCurrent(this, seq, queryRevision, modeRevision, 'flat')) return
        this.boundedReviewPageError = (error as ApiError).message ?? 'Bound Review page could not be loaded'
      } finally {
        if (isBoundedReviewPageCurrent(this, seq, queryRevision, modeRevision, 'flat')) {
          this.boundedReviewPageLoading = false
        }
      }
    },
    async loadBoundedReviewGroups(requestedOffset?: number): Promise<void> {
      if (this.boundedReviewQuery.states?.length === 0 || this.boundedReviewMode !== 'groups') return
      let offset = requestedOffset ?? this.boundedReviewGroupsOffset
      const seq = ++this.boundedReviewGroupsSeq
      const queryRevision = this.boundedReviewQueryRevision
      const modeRevision = this.boundedReviewModeRevision
      this.boundedReviewGroupsOffset = offset
      this.boundedReviewGroupsLoading = true
      this.boundedReviewGroupsError = null
      const params = boundedReviewFilterParams(this.boundedReviewQuery)
      params.limit = 9
      params.offset = offset
      try {
        let response = await useApi().get<BoundReviewGroupsPage>('/api/v1/operations/bounds/groups', params)
        if (!isBoundedReviewPageCurrent(this, seq, queryRevision, modeRevision, 'groups')) return
        if (offset > 0 && response.total > 0 && offset >= response.total) {
          offset = 0
          this.boundedReviewGroupsOffset = 0
          params.offset = 0
          response = await useApi().get<BoundReviewGroupsPage>('/api/v1/operations/bounds/groups', params)
          if (!isBoundedReviewPageCurrent(this, seq, queryRevision, modeRevision, 'groups')) return
        }
        this.boundedReviewGroups = response
        this.boundedReviewGroupsError = null
      } catch (error: unknown) {
        if (!isBoundedReviewPageCurrent(this, seq, queryRevision, modeRevision, 'groups')) return
        this.boundedReviewGroupsError = (error as ApiError).message ?? 'Bound Review groups could not be loaded'
      } finally {
        if (isBoundedReviewPageCurrent(this, seq, queryRevision, modeRevision, 'groups')) {
          this.boundedReviewGroupsLoading = false
        }
      }
    },
    async loadBoundedReviewChild(group: BoundReviewGroupSummary, offset = 0): Promise<void> {
      if (this.boundedReviewQuery.states?.length === 0 || this.boundedReviewMode !== 'groups') return
      const seq = ++this.boundedReviewChildSeq
      const queryRevision = this.boundedReviewQueryRevision
      const modeRevision = this.boundedReviewModeRevision
      const activeChild = this.boundedReviewChildGroup
      const isSameGroup = activeChild?.module === group.module && activeChild.state === group.state
      this.boundedReviewChildGroup = group
      this.boundedReviewChildOffset = offset
      if (!isSameGroup) this.boundedReviewChildPage = null
      else if (this.boundedReviewChildPage?.offset !== offset) this.boundedReviewChildPage = null
      this.boundedReviewChildError = null
      this.boundedReviewChildLoading = true
      const params = boundedReviewWindowParams(this.boundedReviewQuery)
      params.module = group.module
      params.states = [group.state]
      if (this.boundedReviewQuery.q !== undefined && this.boundedReviewQuery.q !== '') {
        params.q = this.boundedReviewQuery.q
      }
      params.sort = this.boundedReviewQuery.sort ?? 'state'
      params.direction = this.boundedReviewQuery.direction ?? 'asc'
      params.limit = this.boundedReviewQuery.limit ?? 50
      params.offset = offset
      try {
        let response = await useApi().get<BoundReviewSeriesPage>('/api/v1/operations/bounds/page', params)
        if (!isBoundedReviewChildCurrent(this, seq, queryRevision, modeRevision, group)) return
        if (offset > 0 && response.total > 0 && offset >= response.total) {
          offset = 0
          this.boundedReviewChildOffset = 0
          params.offset = 0
          response = await useApi().get<BoundReviewSeriesPage>('/api/v1/operations/bounds/page', params)
          if (!isBoundedReviewChildCurrent(this, seq, queryRevision, modeRevision, group)) return
        }
        this.boundedReviewChildPage = response
        this.boundedReviewChildError = null
      } catch (error: unknown) {
        if (!isBoundedReviewChildCurrent(this, seq, queryRevision, modeRevision, group)) return
        this.boundedReviewChildError = (error as ApiError).message ?? 'Bound Review group series could not be loaded'
      } finally {
        if (isBoundedReviewChildCurrent(this, seq, queryRevision, modeRevision, group)) {
          this.boundedReviewChildLoading = false
        }
      }
    },
    selectBoundedReviewSeries(selection: BoundReviewSelection | null): void {
      this.boundedReviewSelectionRevision += 1
      this.boundedReviewDetailSeq += 1
      this.boundedReviewEventsSeq += 1
      this.boundedReviewSelection = selection ? { ...selection } : null
      this.boundedReviewDetail = null
      this.boundedReviewEvents = null
      this.boundedReviewDetailLoading = false
      this.boundedReviewEventsLoading = false
      this.boundedReviewDetailError = null
      this.boundedReviewEventsError = null
    },
    /** Explicitly load exact-key detail, then only its first event page. */
    async loadBoundedReviewDetail(): Promise<void> {
      const selection = this.boundedReviewSelection
      if (!selection) return
      const seq = ++this.boundedReviewDetailSeq
      const selectionRevision = this.boundedReviewSelectionRevision
      const windowRevision = this.boundedReviewWindowRevision
      const selectionModeRevision = this.boundedReviewModeRevision
      const params: Record<string, unknown> = {
        ...boundedReviewWindowParams(this.boundedReviewQuery),
        module: selection.module,
        series_id: selection.series_id,
      }
      const currentSelectionHasDetail = this.boundedReviewDetail !== null &&
        this.boundedReviewDetail.item.module === selection.module &&
        this.boundedReviewDetail.item.series_id === selection.series_id
      this.boundedReviewDetailLoading = true
      this.boundedReviewDetailError = null
      if (!currentSelectionHasDetail) {
        this.boundedReviewEventsSeq += 1
        this.boundedReviewEventsLoading = false
        this.boundedReviewEventsError = null
        this.boundedReviewEvents = null
      }
      try {
        const detail = await useApi().get<BoundReviewSeriesDetail>('/api/v1/operations/bounds/detail', params)
        if (!isBoundedReviewSelectionCurrent(this, seq, selectionRevision, windowRevision, selectionModeRevision, selection, 'detail')) return
        this.boundedReviewDetail = detail
        this.boundedReviewEventsSeq += 1
        this.boundedReviewEventsLoading = false
        this.boundedReviewEventsError = null
        this.boundedReviewEvents = null
      const noEvents = detail.item.latest_event_ts === null &&
        detail.item.violation_count === 0 && detail.item.nobounds_count === 0
        if (noEvents) {
          this.boundedReviewEvents = null
          this.boundedReviewEventsError = null
        } else {
          await this.loadBoundedReviewEvents(0, 100)
        }
      } catch (error: unknown) {
        if (!isBoundedReviewSelectionCurrent(this, seq, selectionRevision, windowRevision, selectionModeRevision, selection, 'detail')) return
        this.boundedReviewDetailError = (error as ApiError).message ?? 'Bound Review detail could not be loaded'
      } finally {
        if (isBoundedReviewSelectionCurrent(this, seq, selectionRevision, windowRevision, selectionModeRevision, selection, 'detail')) {
          this.boundedReviewDetailLoading = false
        }
      }
    },
    async loadBoundedReviewEvents(offset = 0, limit = 100): Promise<void> {
      const selection = this.boundedReviewSelection
      if (!selection) return
      const seq = ++this.boundedReviewEventsSeq
      const selectionRevision = this.boundedReviewSelectionRevision
      const windowRevision = this.boundedReviewWindowRevision
      const selectionModeRevision = this.boundedReviewModeRevision
      const params: Record<string, unknown> = {
        ...boundedReviewWindowParams(this.boundedReviewQuery),
        module: selection.module,
        series_id: selection.series_id,
        limit,
        offset,
      }
      this.boundedReviewEventsLoading = true
      this.boundedReviewEventsError = null
      try {
        let response = await useApi().get<BoundReviewEventsPage>('/api/v1/operations/bounds/events', params)
        if (!isBoundedReviewSelectionCurrent(this, seq, selectionRevision, windowRevision, selectionModeRevision, selection, 'events')) return
        if (offset > 0 && response.total > 0 && offset >= response.total) {
          offset = 0
          params.offset = 0
          response = await useApi().get<BoundReviewEventsPage>('/api/v1/operations/bounds/events', params)
          if (!isBoundedReviewSelectionCurrent(this, seq, selectionRevision, windowRevision, selectionModeRevision, selection, 'events')) return
        }
        if (!isBoundedReviewSelectionCurrent(this, seq, selectionRevision, windowRevision, selectionModeRevision, selection, 'events')) return
        this.boundedReviewEvents = response
        this.boundedReviewEventsError = null
      } catch (error: unknown) {
        if (!isBoundedReviewSelectionCurrent(this, seq, selectionRevision, windowRevision, selectionModeRevision, selection, 'events')) return
        this.boundedReviewEventsError = (error as ApiError).message ?? 'Bound Review events could not be loaded'
      } finally {
        if (isBoundedReviewSelectionCurrent(this, seq, selectionRevision, windowRevision, selectionModeRevision, selection, 'events')) {
          this.boundedReviewEventsLoading = false
        }
      }
    },
    async previewBoundsCorrection(
      module: string,
      seriesId: string,
      action: 'expand' | 'replace' | 'create',
      before: BoundsEnvelope,
      after: BoundsEnvelope,
      reason: string,
    ): Promise<BoundsCorrectionPreview> {
      const response = await useApi().post<Record<string, unknown>>(
        `/api/v1/operations/bounds/${encodeURIComponent(encodeURIComponent(seriesId))}/correction/preview`,
        { module, series_id: seriesId, action, before, after, reason },
      )
      const prior = 'prior' in response ? response.prior : undefined
      const serverAfter: BoundsEnvelope = {
        lower_bounds: { ...((response.lower_bounds as Record<string, number | null>) ?? after.lower_bounds) },
        upper_bounds: { ...((response.upper_bounds as Record<string, number | null>) ?? after.upper_bounds) },
      }
      const normalizedBefore = prior ? toEnvelope(prior) : before
      const affected = Array.from(
        new Set([...Object.keys(serverAfter.lower_bounds), ...Object.keys(serverAfter.upper_bounds)]),
      ).sort()
      return {
        preview_id: typeof response.preview_id === 'string' ? response.preview_id : undefined,
        before: normalizedBefore,
        after: serverAfter,
        affected_features: affected,
        action,
        raw: response,
      }
    },
    async suggestBounds(
      module: string,
      seriesId: string,
      action: 'expand' | 'replace' | 'create',
      from: string,
      to: string,
    ): Promise<BoundSuggestionResponse> {
      return useApi().post<BoundSuggestionResponse>('/api/v1/operations/bounds/suggestion', {
        module,
        series_id: seriesId,
        action,
        from,
        to,
      })
    },
    async applyBoundsCorrection(
      module: string,
      seriesId: string,
      action: 'expand' | 'replace' | 'create',
      before: BoundsEnvelope,
      after: BoundsEnvelope,
      reason = '',
    ): Promise<unknown> {
      return useApi().post(
        `/api/v1/operations/bounds/${encodeURIComponent(encodeURIComponent(seriesId))}/correction/apply`,
        { module, series_id: seriesId, action, before, after, reason },
      )
    },
    async fetchSeriesTimeseries(
      module: string,
      series: string,
      feature: string,
      start: string,
      stop: string,
    ): Promise<TimeseriesBoundPoint[]> {
      const response = await useApi().get<{ data: TimeseriesBoundPoint[] }>('/api/v1/anomalies/bounds', {
        uci: series,
        metric: feature,
        module,
        start,
        stop,
      })
      return response.data ?? []
    },
    async startBoundsTraining(intervals: TrainingInterval[]): Promise<void> {
      validateIntervals(intervals)
      try {
        const response = await useApi().post<RetrainStatus>('/api/v1/training/retrain-boundaries', {
          window_start: intervals[0]?.start,
          window_stop: intervals[intervals.length - 1]?.end,
          intervals: intervals.map((interval) => [interval.start, interval.end]),
        })
        this.trainingError = null
        this.retrainCooldownUntil = null
        this.activeTrainingJob = { id: 0, display_id: response.job_ref ?? 'training' }
        this.recordRetrainStatus({ ...response, state: response.state ?? 'queued', busy: true, scope: 'bounds' })
      } catch (error: unknown) {
        this.captureRetrainError(error)
        throw error
      }
    },
    async startClassifierTraining(intervals: TrainingInterval[], mitreFile: string): Promise<void> {
      validateIntervals(intervals)
      try {
        const response = await useApi().post<RetrainStatus>('/api/v1/training/retrain-classifier', {
          window_start: intervals[0]?.start,
          window_stop: intervals[intervals.length - 1]?.end,
          intervals: intervals.map((interval) => [interval.start, interval.end]),
          mitre_file: mitreFile,
        })
        this.trainingError = null
        this.retrainCooldownUntil = null
        this.activeTrainingJob = { id: 0, display_id: response.job_ref ?? 'classifier-training' }
        this.recordRetrainStatus({ ...response, state: response.state ?? 'queued', busy: true, scope: 'ml' })
      } catch (error: unknown) {
        this.captureRetrainError(error)
        throw error
      }
    },
    captureRetrainError(error: unknown): void {
      const apiError = error as ApiError
      if (apiError.status !== 429) return
      const detail = apiError.detail as ApiErrorDetailObject | undefined
      const retryAfter = typeof detail?.retry_after === 'number' ? Math.max(1, Math.ceil(detail.retry_after)) : 1
      this.retrainCooldownUntil = Date.now() + retryAfter * 1000
      this.trainingError = `Cooldown aktiv, noch ${formatCooldownMinutes(retryAfter)} min`
    },
    advanceRetrainCooldown(): void {
      this.retrainCooldownTick += 1
      if (this.retrainCooldownRemainingSeconds === 0 && this.trainingError?.startsWith('Cooldown aktiv')) {
        this.retrainCooldownUntil = null
        this.trainingError = null
      }
    },
    async reconcileTrainingStatus(): Promise<void> {
      let status: RetrainStatus
      try {
        status = await useApi().get<RetrainStatus>('/api/v1/training/retrain-boundaries/status')
      } catch {
        return
      }
      this.recordRetrainStatus(status)
      if (this.activeTrainingJob === null || !TERMINAL_RETRAIN_STATES.has(status.state)) return
      this.trainingError = status.state === 'failed' ? (status.error ?? 'Training run failed') : null
      this.activeTrainingJob = null
    },
    recordRetrainStatus(status: RetrainStatus): void {
      const scope = status.scope ?? (this.activeTrainingJob ? 'bounds' : null)
      if (!scope) return
      const snapshot: TrainingWindowStatus = {
        state: status.state,
        busy: status.busy,
        windowStart: status.window_start ?? null,
        windowStop: status.window_stop ?? null,
        startedAt: status.started_at ?? null,
        finishedAt: status.finished_at ?? null,
        intervals: status.intervals ?? [],
      }
      this.trainingStatus[scope] = snapshot
      if (status.busy && this.activeTrainingJob === null) {
        this.activeTrainingJob = { id: 0, display_id: status.job_ref ?? 'training' }
      }
      if (status.state === 'succeeded' && snapshot.windowStart && snapshot.windowStop) {
        this.lastCompletedTraining[scope] = snapshot
      }
    },
    async createBaseline(name: string, startTs: string, endTs: string): Promise<void> {
      await useApi().post('/api/v1/baselines', { name, start_ts: startTs, end_ts: endTs })
      await this.load()
    },
  },
})

type BoundedReviewReadGuards = {
  boundedReviewPageSeq: number
  boundedReviewGroupsSeq: number
  boundedReviewChildSeq: number
  boundedReviewSummaryRevision: number
  boundedReviewDetailSeq: number
  boundedReviewEventsSeq: number
  boundedReviewQueryRevision: number
  boundedReviewModeRevision: number
  boundedReviewWindowRevision: number
  boundedReviewSelectionRevision: number
  boundedReviewMode: 'flat' | 'groups'
  boundedReviewSelection: BoundReviewSelection | null
  boundedReviewChildGroup: BoundReviewGroupSummary | null
}

function boundedReviewWindowParams(query: BoundReviewQuery): Record<string, unknown> {
  const params: Record<string, unknown> = {}
  if (query.from !== undefined) params.from = query.from
  else if (query.since !== undefined) params.since = query.since
  if (query.to !== undefined) params.to = query.to
  return params
}

function boundedReviewFilterParams(query: BoundReviewQuery): Record<string, unknown> {
  const params = boundedReviewWindowParams(query)
  if (query.module !== undefined) params.module = query.module
  if (query.states !== undefined) params.states = [...query.states]
  if (query.q !== undefined && query.q !== '') params.q = query.q
  return params
}

function boundedReviewPageParams(query: BoundReviewQuery, offset: number): Record<string, unknown> {
  return {
    ...boundedReviewFilterParams(query),
    sort: query.sort ?? 'state',
    direction: query.direction ?? 'asc',
    limit: query.limit ?? 50,
    offset,
  }
}

function isBoundedReviewPageCurrent(
  state: BoundedReviewReadGuards,
  seq: number,
  queryRevision: number,
  modeRevision: number,
  mode: 'flat' | 'groups',
): boolean {
  const activeSeq = mode === 'flat' ? state.boundedReviewPageSeq : state.boundedReviewGroupsSeq
  return activeSeq === seq && queryRevision === state.boundedReviewQueryRevision &&
    modeRevision === state.boundedReviewModeRevision && state.boundedReviewMode === mode
}

function isBoundedReviewChildCurrent(
  state: BoundedReviewReadGuards,
  seq: number,
  queryRevision: number,
  modeRevision: number,
  group: BoundReviewGroupSummary,
): boolean {
  return state.boundedReviewChildSeq === seq && queryRevision === state.boundedReviewQueryRevision &&
    modeRevision === state.boundedReviewModeRevision && state.boundedReviewMode === 'groups' &&
    state.boundedReviewChildGroup?.module === group.module && state.boundedReviewChildGroup.state === group.state
}

function isBoundedReviewSelectionCurrent(
  state: BoundedReviewReadGuards,
  seq: number,
  selectionRevision: number,
  windowRevision: number,
  modeRevision: number,
  selection: BoundReviewSelection,
  lane: 'detail' | 'events',
): boolean {
  const activeSeq = lane === 'detail' ? state.boundedReviewDetailSeq : state.boundedReviewEventsSeq
  return activeSeq === seq && selectionRevision === state.boundedReviewSelectionRevision &&
    windowRevision === state.boundedReviewWindowRevision && modeRevision === state.boundedReviewModeRevision &&
    state.boundedReviewSelection?.module === selection.module &&
    state.boundedReviewSelection.series_id === selection.series_id
}

function validateIntervals(intervals: TrainingInterval[]): void {
  if (!intervals.length || intervals.some((item) => item.start >= item.end))
    throw new Error('Training intervals must have start before end')
  const ordered = [...intervals].sort((left, right) => left.start.localeCompare(right.start))
  if (ordered.some((item, index) => index > 0 && item.start < ordered[index - 1]!.end))
    throw new Error('Training intervals must not overlap')
}

function formatCooldownMinutes(seconds: number): number {
  return Math.max(1, Math.ceil(seconds / 60))
}
