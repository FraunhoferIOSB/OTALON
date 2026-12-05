import { beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { toRaw } from 'vue'

import { useAlarmsStore } from '~/stores/alarmsStore'
import type { AffectedFeaturesBySeriesEntry } from '~/stores/alarmsStore'
import type { AnomalyGroupItem } from '~/types/api'
import { getGroupsForSeries, getSelectedSeriesAlarmBadge } from '~/utils/alarm-badge'
import { matchesPortCollapseSibling } from '~/utils/uci'
import { GOLDEN_ALARM_GROUPS } from '../mocks/golden-data'

const uci = (
  sourceMac: string,
  destinationMac: string,
  sourceIp: string,
  destinationIp: string,
  sourcePort: string,
  destinationPort: string,
  stack = 'Ethernet:IPv4:UDP',
): string => [sourceMac, destinationMac, 'vlan-1', 'IPv4', sourceIp, destinationIp, sourcePort, destinationPort, stack].join('/')

const FORWARD = uci('02:00:00:00:00:01', '04:00:00:00:00:02', '10.0.0.1', '10.0.0.2', '111', '222')
const FORWARD_ROTATED = uci('02:00:00:00:00:01', '04:00:00:00:00:02', '10.0.0.1', '10.0.0.2', '333', '444')
const REVERSE = uci('04:00:00:00:00:02', '02:00:00:00:00:01', '10.0.0.2', '10.0.0.1', '222', '111')

function group(id: string, series_ids: string[], extra: Partial<AnomalyGroupItem> = {}): AnomalyGroupItem {
  return { ...GOLDEN_ALARM_GROUPS[0]!, id, series_ids, ...extra }
}

function evidence(features: string[], state?: AffectedFeaturesBySeriesEntry['state']): AffectedFeaturesBySeriesEntry {
  return { features, state, rhythmAnomaly: false }
}

describe('alarmsStore alarm-series index lifecycle', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.unstubAllGlobals()
  })

  it('starts empty, replaces pages and appends only unseen IDs in page order', () => {
    const store = useAlarmsStore()
    expect(store.getGroupsForSeries(['anything'])).toEqual([])
    expect(store.getSelectedSeriesAlarmBadge(['anything'])).toEqual({ features: [], state: undefined })

    const original = group('same', ['old-member'])
    store.applyGroupsPage({ data: [original], row_count: 4 }, { append: false })
    expect(store.getGroupsForSeries(['old-member'])).toEqual([original])

    const duplicate = group('same', ['wrong-duplicate'])
    const second = group('second', ['new-member'])
    const third = group('third', ['new-member'])
    store.applyGroupsPage({ data: [duplicate, second, third], row_count: 4 }, { append: true })
    expect(store.groups.map(({ id }) => id)).toEqual(['same', 'second', 'third'])
    // store.groups yields reactive proxies; the stored raw object is the assigned fixture.
    expect(toRaw(store.groups[0])).toBe(original)
    expect(store.getGroupsForSeries(['new-member'])).toEqual([second, third])

    const replacement = group('same', ['replacement-member'])
    store.applyGroupsPage({ data: [replacement], row_count: 1 }, { append: false })
    expect(store.getGroupsForSeries(['old-member'])).toEqual([])
    expect(store.getGroupsForSeries(['replacement-member'])).toEqual([replacement])
  })

  it('preserves legacy append filtering for duplicate IDs within one incoming page', () => {
    const store = useAlarmsStore()
    const already = group('already', ['already-member'])
    store.applyGroupsPage({ data: [already], row_count: 3 }, { append: false })

    const alreadyDuplicate = group('already', ['excluded-duplicate-member'])
    const firstNew = group('new', ['first-new-member'])
    const secondNew = group('new', ['second-new-member'])
    store.applyGroupsPage({ data: [alreadyDuplicate, firstNew, secondNew], row_count: 3 }, { append: true })

    // Legacy: only IDs present BEFORE the page are excluded; same-page duplicates are kept.
    expect(store.groups.map(({ id }) => id)).toEqual(['already', 'new', 'new'])
    expect(store.groups).toHaveLength(3)
    expect(toRaw(store.groups[0])).toBe(already)
    expect(toRaw(store.groups[1])).toBe(firstNew)
    expect(toRaw(store.groups[2])).toBe(secondNew)
    expect(store.totalCount).toBe(3)
    expect(store.hasMore).toBe(false)
    expect(store.getGroupsForSeries(['excluded-duplicate-member'])).toEqual([])
    expect(
      store.alarmSeriesGroupIndex
        .findGroupsForSeries(['first-new-member', 'second-new-member'])
        .map(({ memberId, groupOrdinal }) => [groupOrdinal, memberId]),
    ).toEqual([[1, 'first-new-member'], [2, 'second-new-member']])
  })

  it('tracks direct membership edits, ordering, patches and reset without stale lookup results', () => {
    const store = useAlarmsStore()
    const first = group('first', ['alpha'])
    const second = group('second', ['beta'])
    store.groups = [first, second]
    const initial = store.alarmSeriesGroupIndex

    store.groups[0]!.series_ids.push('pushed')
    expect(store.getGroupsForSeries(['pushed'])).toEqual([first])
    expect(store.alarmSeriesGroupIndex).not.toBe(initial)
    const afterPush = store.alarmSeriesGroupIndex

    store.groups[0]!.series_ids.splice(0, 1, 'spliced')
    expect(store.getGroupsForSeries(['alpha'])).toEqual([])
    expect(store.getGroupsForSeries(['spliced'])).toEqual([first])
    expect(store.alarmSeriesGroupIndex).not.toBe(afterPush)

    store.$patch((state) => {
      state.groups.reverse()
      state.groups[1]!.series_ids[0] = 'patched'
    })
    expect(store.getGroupsForSeries(['patched'])).toEqual([first])
    expect(store.getGroupsForSeries(['beta'])).toEqual([second])

    store.$reset()
    expect(store.getGroupsForSeries(['patched'])).toEqual([])
    expect(store.groups).toEqual([])
  })

  it('reuses one index for repeated queries and ignores evidence and label-only mutations', () => {
    const store = useAlarmsStore()
    const target = group('target', [FORWARD])
    const unrelated = group('unrelated', ['unrelated-series'])
    store.groups = [target, unrelated]
    // Mutations must go through the reactive proxies held by the store; raw edits bypass Vue tracking.
    const targetProxy = store.groups[0]!
    const unrelatedProxy = store.groups[1]!
    expect(targetProxy).not.toBe(target)
    expect(toRaw(targetProxy)).toBe(target)
    const firstIndex = store.alarmSeriesGroupIndex
    const firstBuildCount = store.alarmSeriesGroupIndexBuildCount

    for (let index = 0; index < 300; index += 1) {
      expect(store.hasAlarmForSeries(index % 2 === 0 ? FORWARD : 'missing')).toBe(index % 2 === 0)
      expect(store.getGroupsForSeries([FORWARD])).toEqual([target])
    }
    expect(store.alarmSeriesGroupIndex).toBe(firstIndex)
    expect(store.alarmSeriesGroupIndexBuildCount).toBe(firstBuildCount)
    expect(store.alarmSeriesCandidateVerifications).toBeGreaterThan(0)
    store.resetAlarmSeriesCandidateVerifications()
    expect(store.alarmSeriesCandidateVerifications).toBe(0)

    targetProxy.primary_type = 'updated-label'
    targetProxy.affected_features = ['packet_count']
    targetProxy.affected_feature_state = 'BoundViolation'
    expect(store.alarmSeriesGroupIndex).toBe(firstIndex)
    expect(store.alarmSeriesGroupIndexBuildCount).toBe(firstBuildCount)

    unrelatedProxy.series_ids.push('new-unrelated-member')
    expect(store.getGroupsForSeries(['new-unrelated-member'])).toEqual([unrelated])
    expect(store.alarmSeriesGroupIndex).not.toBe(firstIndex)
    expect(store.getGroupsForSeries(['new-unrelated-member'])[0]).toBe(unrelatedProxy)
  })

  it('exposes live candidate verification diagnostics that track the actual index counter', () => {
    const store = useAlarmsStore()
    store.groups = [group('target', [FORWARD]), group('unrelated', ['unrelated-series'])]
    const index = store.alarmSeriesGroupIndex
    const buildCount = store.alarmSeriesGroupIndexBuildCount
    expect(store.alarmSeriesCandidateVerifications).toBe(0)
    expect(index.candidateVerifications).toBe(0)

    expect(store.hasAlarmForSeries(FORWARD)).toBe(true)
    const afterFirst = store.alarmSeriesCandidateVerifications
    expect(afterFirst).toBeGreaterThan(0)
    expect(afterFirst).toBe(index.candidateVerifications)
    expect(store.alarmSeriesGroupIndex.candidateVerifications).toBe(afterFirst)

    expect(store.hasAlarmForSeries(FORWARD)).toBe(true)
    const afterSecond = store.alarmSeriesCandidateVerifications
    expect(afterSecond).toBeGreaterThan(afterFirst)
    expect(afterSecond).toBe(index.candidateVerifications)

    store.resetAlarmSeriesCandidateVerifications()
    expect(index.candidateVerifications).toBe(0)
    expect(store.alarmSeriesCandidateVerifications).toBe(0)

    expect(store.hasAlarmForSeries(FORWARD)).toBe(true)
    expect(store.alarmSeriesCandidateVerifications).toBeGreaterThan(0)
    expect(store.alarmSeriesCandidateVerifications).toBe(index.candidateVerifications)
    expect(store.alarmSeriesCandidateVerifications).toBe(afterFirst)

    // Evidence/label-only edits neither rebuild identity nor disturb the live counter.
    const beforeEvidence = store.alarmSeriesCandidateVerifications
    store.groups[0]!.primary_type = 'label-only'
    store.affectedFeaturesByGroup = { target: { features: [], state: undefined, bySeries: {} } }
    expect(store.alarmSeriesGroupIndex).toBe(index)
    expect(store.alarmSeriesGroupIndexBuildCount).toBe(buildCount)
    expect(store.alarmSeriesCandidateVerifications).toBe(beforeEvidence)
    expect(store.alarmSeriesCandidateVerifications).toBe(index.candidateVerifications)
  })

  it('uses indexed group-scoped queries with the requested matcher orientation', () => {
    const stored = group('reverse-stored', [REVERSE])
    const store = useAlarmsStore()
    store.groups = [stored]
    // Group-reference scoping is by the reactive proxy the store actually holds.
    const storedProxy = store.groups[0]!
    expect(toRaw(storedProxy)).toBe(stored)

    const members = store.getMatchingMembersForGroup(storedProxy, [FORWARD])
    expect(members).toEqual([
      expect.objectContaining({ group: storedProxy, memberId: REVERSE, memberOrdinal: 0 }),
    ])
    expect(members[0]?.group).toBe(storedProxy)
    expect(store.matchesGroupSeries(storedProxy, FORWARD)).toBe(true)
    expect(store.getMatchingMembersForGroup(storedProxy, [''])).toEqual([])
    expect(store.matchesGroupSeries(group('not-loaded', [FORWARD]), FORWARD)).toBe(false)
  })

  it('keeps identity through same-membership SSE payload updates and rebuilds for SSE membership/order changes', () => {
    const store = useAlarmsStore()
    const existing = group('event', [FORWARD, 'other'])
    store.groups = [existing]
    const existingProxy = store.groups[0]!
    expect(toRaw(existingProxy)).toBe(existing)
    const existingSeriesIds = existingProxy.series_ids
    const identity = store.alarmSeriesGroupIndex

    store.handleAnomalyUpdate(group('event', [FORWARD, 'other'], {
      primary_type: 'new-label',
      confirmed: true,
      affected_features: ['fresh-feature'],
    }))
    expect(store.groups[0]).toBe(existingProxy)
    expect(store.groups[0]!.series_ids).toBe(existingSeriesIds)
    expect(existing.primary_type).toBe('new-label')
    expect(existing.affected_features).toEqual(['fresh-feature'])
    expect(store.alarmSeriesGroupIndex).toBe(identity)

    store.handleAnomalyUpdate(group('event', ['new-member', FORWARD]))
    expect(store.groups[0]).not.toBe(existingProxy)
    expect(store.getGroupsForSeries(['new-member'])).toHaveLength(1)
    expect(store.alarmSeriesGroupIndex).not.toBe(identity)

    const beforePrepend = store.alarmSeriesGroupIndex
    store.handleAnomalyUpdate(group('prepended', ['prepended-member']))
    expect(store.groups[0]?.id).toBe('prepended')
    expect(store.alarmSeriesGroupIndex).not.toBe(beforePrepend)
  })

  it('removes omitted non-identity metadata on same-membership SSE updates without replacing the group', () => {
    const store = useAlarmsStore()
    const existing = group('omit', [FORWARD], { affected_features: ['stale-feature'], primary_type: 'old-label' })
    store.groups = [existing]
    const existingProxy = store.groups[0]!
    const identity = store.alarmSeriesGroupIndex

    const incoming = group('omit', [FORWARD], { primary_type: 'fresh-label' })
    Reflect.deleteProperty(incoming, 'affected_features')
    store.handleAnomalyUpdate(incoming)

    expect(store.groups[0]).toBe(existingProxy)
    expect('affected_features' in existingProxy).toBe(false)
    expect(existingProxy.primary_type).toBe('fresh-label')
    expect(existingProxy.id).toBe('omit')
    expect(existingProxy.series_ids).toEqual([FORWARD])
    expect(store.alarmSeriesGroupIndex).toBe(identity)
  })

  it('invalidates an empty identity snapshot when the actual module/time query window changes', async () => {
    const store = useAlarmsStore()
    const fetch = vi.fn(async () => ({ data: [], row_count: 0 }))
    vi.stubGlobal('$fetch', fetch)

    const initial = store.alarmSeriesGroupIndex
    await store.fetchGroups({ module: 'conn' }, { start: '2026-01-01T00:00:00Z', stop: '2026-01-02T00:00:00Z' })
    const changedWindow = store.alarmSeriesGroupIndex
    expect(changedWindow).not.toBe(initial)
    expect(fetch).toHaveBeenCalledWith('/api/v1/anomalies/groups', {
      params: {
        module: 'conn',
        limit: 50,
        start: '2026-01-01T00:00:00Z',
        stop: '2026-01-02T00:00:00Z',
      },
    })

    await store.fetchGroups({ module: 'mac' }, { start: '2026-01-01T00:00:00Z', stop: '2026-01-02T00:00:00Z' })
    expect(store.alarmSeriesGroupIndex).not.toBe(changedWindow)
  })

  it('keeps indexes isolated between Pinia instances', () => {
    const firstStore = useAlarmsStore()
    firstStore.groups = [group('first-store', [FORWARD])]
    const firstIndex = firstStore.alarmSeriesGroupIndex

    setActivePinia(createPinia())
    const secondStore = useAlarmsStore()
    secondStore.groups = [group('second-store', [REVERSE])]
    const secondIndex = secondStore.alarmSeriesGroupIndex

    expect(secondIndex).not.toBe(firstIndex)
    expect(secondStore.getGroupsForSeries([FORWARD])).toHaveLength(1)
    expect(firstStore.alarmSeriesGroupIndex).toBe(firstIndex)
  })

  it('differentially matches slow group and badge helpers across matcher edge cases', () => {
    const reverseOneSharedMac = uci('06:00:00:00:00:03', '02:00:00:00:00:01', '10.0.0.2', '10.0.0.1', '222', '111')
    const wildcardReverse = uci('04:00:00:00:00:02', '02:00:00:00:00:01', '10.0.0.2', '10.0.0.1', '222', '*')
    const multicast = uci('01:00:00:00:00:01', '02:00:00:00:00:02', '10.0.0.1', '10.0.0.2', '111', '222')
    const multicastReverse = uci('02:00:00:00:00:02', '01:00:00:00:00:01', '10.0.0.2', '10.0.0.1', '222', '111')
    const groups = [
      group('malformed', ['bad/mac/value', 'bad/mac/value////one/two/']),
      group('reverse-or', [reverseOneSharedMac]),
      group('wildcard', [wildcardReverse]),
      group('case-sensitive', [FORWARD.replace('IPv4', 'ipv4')]),
      group('multicast', [multicastReverse]),
      group('empty-member', ['', FORWARD]),
      group('feature-order', [FORWARD_ROTATED, FORWARD]),
      group('nobounds', [REVERSE]),
    ]
    const store = useAlarmsStore()
    store.groups = groups
    const selections = [
      ['bad/mac/value////other', FORWARD],
      [FORWARD],
      [wildcardReverse],
      [multicast],
      ['', FORWARD],
      [],
      ['unmatched'],
    ]

    for (const selected of selections) {
      expect(store.getGroupsForSeries(selected)).toEqual(getGroupsForSeries(groups, selected))
    }
    expect(matchesPortCollapseSibling(multicastReverse, multicast)).toBe(false)
    expect(store.getGroupsForSeries([''])).toEqual([])

    store.affectedFeaturesByGroup = {
      'feature-order': {
        features: [], state: undefined,
        bySeries: {
          [FORWARD_ROTATED]: evidence(['second', 'shared'], 'BoundViolation'),
          [FORWARD]: evidence(['first', 'shared'], 'BoundViolation'),
        },
      },
      nobounds: {
        features: [], state: undefined,
        bySeries: { [REVERSE]: evidence(['last'], 'NoBounds') },
      },
    }
    const selected = [FORWARD, FORWARD_ROTATED, REVERSE]
    expect(store.getSelectedSeriesAlarmBadge(selected)).toEqual(
      getSelectedSeriesAlarmBadge(groups, store.affectedFeaturesByGroup, selected),
    )
    expect(store.getSelectedSeriesAlarmBadge(selected)).toEqual({
      features: ['second', 'shared', 'last'],
      state: 'NoBounds',
    })
  })

  it('does not skip a first matching member that has no evidence and reads later evidence live', () => {
    const selectedGroup = group('first-without-evidence', [FORWARD, FORWARD_ROTATED])
    const laterGroup = group('later-evidence', [REVERSE])
    const groups = [selectedGroup, laterGroup]
    const store = useAlarmsStore()
    store.groups = groups
    store.affectedFeaturesByGroup = {
      'first-without-evidence': {
        features: [], state: undefined,
        bySeries: { [FORWARD_ROTATED]: evidence(['must-not-fall-through'], 'NoBounds') },
      },
      'later-evidence': {
        features: [], state: undefined,
        bySeries: { [REVERSE]: evidence(['later'], 'BoundViolation') },
      },
    }
    const index = store.alarmSeriesGroupIndex
    expect(store.getSelectedSeriesAlarmBadge([FORWARD, FORWARD_ROTATED, REVERSE])).toEqual(
      getSelectedSeriesAlarmBadge(groups, store.affectedFeaturesByGroup, [FORWARD, FORWARD_ROTATED, REVERSE]),
    )
    expect(store.getSelectedSeriesAlarmBadge([FORWARD, FORWARD_ROTATED, REVERSE])).toEqual({
      features: ['later'],
      state: 'BoundViolation',
    })

    store.affectedFeaturesByGroup['first-without-evidence']!.bySeries[FORWARD] = evidence(['new-live-feature'], 'NoBounds')
    expect(store.alarmSeriesGroupIndex).toBe(index)
    expect(store.getSelectedSeriesAlarmBadge([FORWARD, REVERSE])).toEqual({
      features: ['new-live-feature', 'later'],
      state: 'NoBounds',
    })
  })

  it('updates live badge evidence from the existing feature endpoints without rebuilding identity', async () => {
    const selectedGroup = group('fetched-evidence', ['evidence-series'])
    const store = useAlarmsStore()
    store.groups = [selectedGroup]
    const index = store.alarmSeriesGroupIndex
    const fetch = vi.fn(async (url: string) => {
      if (url === '/api/v1/anomalies/series') {
        return { data: [{ series_id: 'evidence-series', violated_features: ['packet_count'] }] }
      }
      return { items: [] }
    })
    vi.stubGlobal('$fetch', fetch)

    await store.fetchAffectedFeatures(selectedGroup)
    expect(store.alarmSeriesGroupIndex).toBe(index)
    expect(store.getSelectedSeriesAlarmBadge(['evidence-series'])).toEqual({
      features: ['packet_count'],
      state: 'BoundViolation',
    })
    expect(fetch).toHaveBeenCalledTimes(1)
  })

  it('keeps captured member IDs stable on old index snapshots after live array edits', () => {
    const store = useAlarmsStore()
    const target = group('mutable', [FORWARD])
    store.groups = [target]
    const targetProxy = store.groups[0]!
    expect(toRaw(targetProxy)).toBe(target)
    const oldIndex = store.alarmSeriesGroupIndex
    expect(oldIndex.findGroupsForSeries([FORWARD])[0]?.memberId).toBe(FORWARD)

    // Mutate through the stored proxy so Vue tracking invalidates the cached index.
    targetProxy.series_ids[0] = REVERSE
    expect(oldIndex.findGroupsForSeries([FORWARD])[0]?.memberId).toBe(FORWARD)
    const newIndex = store.alarmSeriesGroupIndex
    expect(newIndex).not.toBe(oldIndex)
    // The unchanged matcher still treats FORWARD as matching the reverse-direction REVERSE member.
    expect(matchesPortCollapseSibling(REVERSE, FORWARD)).toBe(true)
    expect(newIndex.findGroupsForSeries([FORWARD])[0]?.memberId).toBe(REVERSE)
    expect(store.getGroupsForSeries([FORWARD])).toEqual([targetProxy])
    expect(store.getGroupsForSeries([FORWARD])[0]).toBe(targetProxy)
    expect(store.alarmSeriesGroupIndex.findGroupsForSeries([REVERSE])[0]?.memberId).toBe(REVERSE)
    expect(store.getGroupsForSeries(['unrelated-after-edit'])).toEqual([])
  })

  it('preserves fetch, append, selection, failure state and optimistic mutation behavior', async () => {
    const first = group('fetch-first', ['fetch-a'], { confirmed: false })
    const duplicate = group('fetch-first', ['duplicate-payload'])
    const second = group('fetch-second', ['fetch-b'])
    const calls: Array<{ url: string; params?: Record<string, unknown>; method?: string }> = []
    const fetch = vi.fn(async (url: string, options?: { params?: Record<string, unknown>; method?: string }) => {
      calls.push({ url, params: options?.params, method: options?.method })
      if (options?.method === 'PATCH') throw Object.assign(new Error('offline'), { status: 503 })
      if (options?.params?.module === 'fail') throw new Error('fetch failed')
      if (options?.params?.offset === 1) return { data: [duplicate, second], row_count: 3 }
      return { data: [first], row_count: 3 }
    })
    vi.stubGlobal('$fetch', fetch)
    const store = useAlarmsStore()

    await store.fetchGroups()
    expect(store.groups).toEqual([first])
    expect(store.hasMore).toBe(true)
    await store.loadMore()
    expect(store.groups.map(({ id }) => id)).toEqual(['fetch-first', 'fetch-second'])
    expect(store.totalCount).toBe(3)
    expect(store.hasMore).toBe(true)

    store.selectGroup('fetch-first')
    expect(store.selectedGroup?.id).toBe('fetch-first')
    await store.fetchGroups({ module: 'fail' })
    expect(store.groups.map(({ id }) => id)).toEqual(['fetch-first', 'fetch-second'])
    expect(store.error).toContain('Failed to fetch alarm groups')

    await store.confirmGroup('fetch-first')
    expect(store.groups[0]?.confirmed).toBe(false)
    expect(store.error).toContain('Failed to confirm group')
    expect(calls.some(({ params }) => params?.offset === 1)).toBe(true)
    expect(store.isLoadingMore).toBe(false)
  })
})
