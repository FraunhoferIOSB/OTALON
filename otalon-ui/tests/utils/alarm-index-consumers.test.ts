import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { runInNewContext } from 'node:vm'

import { createPinia, setActivePinia } from 'pinia'
import { computed, ref } from 'vue'
import { compileScript, parse } from '@vue/compiler-sfc'
import * as ts from 'typescript'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { useAlarmsStore } from '~/stores/alarmsStore'
import { useConnectionsStore } from '~/stores/connectionsStore'
import type { AnomalyGroupItem } from '~/types/api'
import type { Connection } from '~/types/golden-data'
import { indexedAlarmFilteredConnections } from '~/utils/indexed-alarm-connections'
import { selectorBadge } from '~/utils/selector-consumer'
import { AlarmSeriesGroupIndex, OrderedAlarmSeriesIndex } from '~/utils/alarm-series-index'
import type { SeriesMatchOrientation } from '~/utils/alarm-series-index'
import { getSelectedSeriesAlarmBadge as slowSelectedSeriesAlarmBadge } from '~/utils/alarm-badge'
import { alarmFilteredConnections, matchesPortCollapseAlarmFilter, matchesPortCollapseSibling, parseUciToConnection } from '~/utils/uci'

const uci = (
  sourceMac: string,
  destinationMac: string,
  sourceIp: string,
  destinationIp: string,
  sourcePort: string,
  destinationPort: string,
  options: { vlan?: string; ipProtocol?: string; stack?: string } = {},
): string => [
  sourceMac,
  destinationMac,
  options.vlan ?? 'vlan-1',
  options.ipProtocol ?? 'IPv4',
  sourceIp,
  destinationIp,
  sourcePort,
  destinationPort,
  options.stack ?? 'Ethernet:IPv4:UDP',
].join('/')

const A = uci('02:00:00:00:00:01', '04:00:00:00:00:02', '10.0.0.1', '10.0.0.2', '111', '222')
const A_ROTATED = uci('02:00:00:00:00:01', '04:00:00:00:00:02', '10.0.0.1', '10.0.0.2', '333', '444')
const REVERSE = uci('04:00:00:00:00:02', '02:00:00:00:00:01', '10.0.0.2', '10.0.0.1', '222', '111')
const REVERSE_SOURCE_OR = uci('06:00:00:00:00:03', '02:00:00:00:00:01', '10.0.0.2', '10.0.0.1', '222', '111')
const REVERSE_DESTINATION_OR = uci('04:00:00:00:00:02', '08:00:00:00:00:04', '10.0.0.2', '10.0.0.1', '222', '111')
const WILDCARD = uci('02:00:00:00:00:01', '04:00:00:00:00:02', '10.0.0.1', '10.0.0.2', '*', '222')
const WRONG_REVERSE_PORTS = uci('04:00:00:00:00:02', '02:00:00:00:00:01', '10.0.0.2', '10.0.0.1', '999', '888')
const MULTICAST = uci('01:00:00:00:00:01', '02:00:00:00:00:02', '10.0.0.1', '10.0.0.2', '111', '222')
const MULTICAST_REVERSE = uci('02:00:00:00:00:02', '01:00:00:00:00:01', '10.0.0.2', '10.0.0.1', '222', '111')
const BROADCAST = uci('02:00:00:00:00:01', 'ff:ff:ff:ff:ff:ff', '10.0.0.1', '10.0.0.2', '111', '222')
const BROADCAST_REVERSE = uci('ff:ff:ff:ff:ff:ff', '02:00:00:00:00:01', '10.0.0.2', '10.0.0.1', '222', '111')
const OFF_PAGE = uci('0a:00:00:00:00:01', '0c:00:00:00:00:02', '10.9.0.1', '10.9.0.2', '80', '443')

function group(id: string, series_ids: string[], extra: Partial<AnomalyGroupItem> = {}): AnomalyGroupItem {
  return {
    id,
    module: 'conn',
    start_timestamp: '2026-01-01T00:00:00Z',
    end_timestamp: '2026-01-01T01:00:00Z',
    primary_type: 'synthetic',
    multi_type: false,
    confirmed: false,
    is_active: false,
    series_ids,
    anomaly_type_stats: {},
    ...extra,
  }
}

function row(seriesId: string, presence: 'live' | 'silent' = 'live'): Connection {
  return parseUciToConnection({ uci: seriesId }, presence)
}

function compareWithSlowOracle(selectable: Connection[], seriesIds: string[], anomalousIds: Set<string>): Connection[] {
  const selected = new Set(seriesIds)
  const anomalous = (seriesId: string): boolean => anomalousIds.has(seriesId)
  const actual = indexedAlarmFilteredConnections(
    selectable,
    seriesIds,
    anomalous,
    (connection) => matchesPortCollapseAlarmFilter(connection.uci, selected),
  )
  expect(actual).toEqual(alarmFilteredConnections(selectable, seriesIds, anomalous))
  return actual
}

function extractActualPageConsumers(
  alarmsStore: ReturnType<typeof useAlarmsStore>,
  connectionsStore: { selectableConnections: Connection[]; selectedUci: string | null },
  selectedGroupId: string | null = null,
) {
  const filename = resolve(process.cwd(), 'app/pages/connections.vue')
  const source = readFileSync(filename, 'utf8')
  const parsed = parse(source, { filename })
  if (!parsed.descriptor.scriptSetup) throw new Error('Connections page has no script setup')
  compileScript(parsed.descriptor, { id: 'c3-consumer-setup-extract' })

  const statements = ts.createSourceFile(filename, parsed.descriptor.scriptSetup.content, ts.ScriptTarget.Latest, true)
  const names = new Set(['selectedSeriesAlarmBadge'])
  const selectedStatements = statements.statements.filter((statement) => {
    if (ts.isFunctionDeclaration(statement)) return Boolean(statement.name && names.has(statement.name.text))
    return ts.isVariableStatement(statement) && statement.declarationList.declarations.some(
      (declaration) => ts.isIdentifier(declaration.name) && names.has(declaration.name.text),
    )
  })
  const compiled = ts.transpileModule(selectedStatements.map((statement) => statement.getText(statements)).join('\n'), {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.None },
  }).outputText

  // E5 moved row/filter authority to the API. Preserve the index compatibility
  // oracles below, but feed its real aggregate through the CURRENT page's actual
  // badge binding. Mounted tests separately exercise server pages/selection.
  const indexCompatibility = {
    isAnomalous: (seriesId: string): boolean => {
      const direct = new Set(alarmsStore.groups.flatMap((group) => group.series_ids ?? []))
      return direct.has(seriesId) || alarmsStore.hasAlarmForSeries(seriesId)
    },
  }
  const filteredByAlarm = computed(() => {
    const group = alarmsStore.groups.find((entry) => entry.id === selectedGroupId)
    return indexedAlarmFilteredConnections(
      connectionsStore.selectableConnections,
      group?.series_ids ?? [],
      indexCompatibility.isAnomalous,
      (connection) => group ? alarmsStore.matchesGroupSeries(group, connection.uci, 'query-left') : false,
    )
  })
  const producerTransport = {
    get selectorAlarmPage() {
      const badge = alarmsStore.getSelectedSeriesAlarmBadge([connectionsStore.selectedUci ?? ''])
      return { badge: { ...badge, state: badge.state ?? null } }
    },
  }
  return runInNewContext(`${compiled}\n({ isAnomalous: indexCompatibility.isAnomalous, filteredByAlarm, selectedSeriesAlarmBadge })`, {
    indexCompatibility,
    filteredByAlarm,
    connectionsStore: producerTransport,
    computed,
    selectorBadge,
  }) as {
    isAnomalous: (seriesId: string) => boolean
    filteredByAlarm: { value: Connection[] }
    selectedSeriesAlarmBadge: { value: { features: string[]; state: 'NoBounds' | 'BoundViolation' | undefined } }
  }
}

beforeEach(() => {
  vi.restoreAllMocks()
  setActivePinia(createPinia())
  vi.unstubAllGlobals()
})

describe('indexed Connections alarm consumers', () => {
  it('matches complete slow-reference rows for empty groups, duplicates, malformed IDs, and alarm matcher edges', () => {
    const malformed = 'bad/mac/value////one/two/'
    const malformedSibling = 'bad/mac/value////three/four/'
    const casingNegative = A.replace('IPv4', 'ipv4')
    const rows = [
      row(A),
      row(A_ROTATED, 'silent'),
      row(A),
      row(REVERSE_SOURCE_OR),
      row(REVERSE_DESTINATION_OR),
      row(WILDCARD),
      row(WRONG_REVERSE_PORTS),
      row(casingNegative),
      row(MULTICAST),
      row(MULTICAST_REVERSE),
      row(BROADCAST),
      row(BROADCAST_REVERSE),
      row(malformed),
      row('bad/mac/value'),
      row('mac_traffic:non-uci'),
      row('mac_traffic:member'),
    ]
    const anomalousIds = new Set([A, malformed, ''])
    const selectedSets = [
      [],
      [A, A_ROTATED, A],
      [REVERSE, A, REVERSE_SOURCE_OR, REVERSE_DESTINATION_OR, 'proto:non-uci'],
      [WILDCARD, WRONG_REVERSE_PORTS, casingNegative, MULTICAST_REVERSE, BROADCAST_REVERSE, malformedSibling, 'mac_traffic:member'],
      ['mac_traffic:non-uci', 'bad/mac/value', 'bad/mac/value', 'short/id'],
    ]

    for (const seriesIds of selectedSets) compareWithSlowOracle(rows, seriesIds, anomalousIds)
    const emptyGroupRows = indexedAlarmFilteredConnections(rows, [], (seriesId) => anomalousIds.has(seriesId))
    expect(emptyGroupRows).toEqual(alarmFilteredConnections(rows, [], (seriesId) => anomalousIds.has(seriesId)))
    expect(emptyGroupRows[0]).not.toBe(rows[0])
    expect(emptyGroupRows[1]).toBe(rows[1])
    expect(rows[0]?.state).toBe('normal')
    expect(indexedAlarmFilteredConnections([row('mac_traffic:member')], ['mac_traffic:member'], () => false))
      .toEqual(alarmFilteredConnections([row('mac_traffic:member')], ['mac_traffic:member'], () => false))
    expect(indexedAlarmFilteredConnections([], ['mac_traffic:member'], () => false)).toEqual([])
  })

  it('matches the slow evolving absence oracle in multiple orders without transitive closure', () => {
    const c = uci('04:00:00:00:00:02', '02:00:00:00:00:01', '10.0.0.2', '10.0.0.1', '444', '333')
    expect(matchesPortCollapseSibling(A, A_ROTATED)).toBe(true)
    expect(matchesPortCollapseSibling(A_ROTATED, c)).toBe(true)
    expect(matchesPortCollapseSibling(A, c)).toBe(false)

    for (const order of [[A, A_ROTATED, c], [A_ROTATED, A, c], [c, A_ROTATED, A], [c, A, A_ROTATED]]) {
      const actual = compareWithSlowOracle([], order, new Set())
      expect(actual.map(({ uci: id }) => id)).toEqual(alarmFilteredConnections([], order, () => false).map(({ uci: id }) => id))
    }
    expect(compareWithSlowOracle([], [A, A_ROTATED, c], new Set()).map(({ uci: id }) => id)).toEqual([A, c])
  })

  it('keeps live/profile exact-ID dedup, sibling rows, repeated profiles, and source order unchanged', () => {
    const connections = useConnectionsStore()
    connections.connections = [row(A)]
    connections.profiledUcis = [A_ROTATED, A, A_ROTATED, REVERSE]
    connections.setShowSilentProfiled(true)

    const selectable = connections.selectableConnections
    expect(selectable.map(({ uci: id }) => id)).toEqual([A, A_ROTATED, A_ROTATED, REVERSE])
    expect(selectable.map(({ presence }) => presence)).toEqual(['live', 'silent', 'silent', 'silent'])
    expect(indexedAlarmFilteredConnections(selectable, [], () => false)).toEqual(
      alarmFilteredConnections(selectable, [], () => false),
    )
  })

  it('composes with one cached store index across row, query-left filter, and selected badge paths', () => {
    const alarms = useAlarmsStore()
    const stored = group('inactive-loaded', [A])
    alarms.groups = [stored]
    const selectedGroup = alarms.groups[0]!
    const connections = useConnectionsStore()
    connections.connections = [row(A_ROTATED)]
    connections.selectConnection(A_ROTATED)
    alarms.affectedFeaturesByGroup = {
      'inactive-loaded': {
        features: ['packet_count'],
        state: 'BoundViolation',
        bySeries: { [A]: { features: ['packet_count'], state: 'BoundViolation', rhythmAnomaly: false } },
      },
    }
    const rowQuery = vi.spyOn(alarms, 'hasAlarmForSeries')
    const groupQuery = vi.spyOn(alarms, 'matchesGroupSeries')
    const badgeQuery = vi.spyOn(alarms, 'getSelectedSeriesAlarmBadge')
    const orientations: string[] = []
    const originalFindMatches = OrderedAlarmSeriesIndex.prototype.findMatches
    const findMatches = vi.spyOn(OrderedAlarmSeriesIndex.prototype, 'findMatches').mockImplementation(function (
      this: OrderedAlarmSeriesIndex,
      query: string,
      orientation?: SeriesMatchOrientation,
    ) {
      orientations.push(orientation ?? 'indexed-left')
      return originalFindMatches.call(this, query, orientation)
    })
    const fetch = vi.fn()
    vi.stubGlobal('$fetch', fetch)
    const page = extractActualPageConsumers(alarms, connections, stored.id)
    const identity = alarms.alarmSeriesGroupIndex
    const builds = alarms.alarmSeriesGroupIndexBuildCount

    expect(page.isAnomalous(A_ROTATED)).toBe(true)
    expect(rowQuery).toHaveBeenCalledWith(A_ROTATED)
    expect(page.filteredByAlarm.value.map(({ uci: id }) => id)).toEqual([A_ROTATED])
    expect(groupQuery).toHaveBeenCalledWith(selectedGroup, A_ROTATED, 'query-left')
    expect(page.selectedSeriesAlarmBadge.value).toEqual({ features: ['packet_count'], state: 'BoundViolation' })
    expect(badgeQuery).toHaveBeenCalledWith([A_ROTATED])
    expect(orientations.slice(0, 4)).toEqual(['indexed-left', 'query-left', 'indexed-left', 'indexed-left'])
    expect(orientations).toContain('query-left')
    expect(alarms.alarmSeriesGroupIndex).toBe(identity)
    expect(alarms.alarmSeriesGroupIndexBuildCount).toBe(builds)
    expect(page.isAnomalous(A_ROTATED)).toBe(true)
    connections.connections = [row(A_ROTATED), row(A)]
    expect(page.filteredByAlarm.value.map(({ uci: id }) => id)).toEqual([A_ROTATED, A])
    connections.selectConnection(A)
    expect(page.selectedSeriesAlarmBadge.value).toEqual({ features: ['packet_count'], state: 'BoundViolation' })
    expect(alarms.alarmSeriesGroupIndex).toBe(identity)
    expect(alarms.alarmSeriesGroupIndexBuildCount).toBe(builds)
    connections.selectConnection(OFF_PAGE)
    expect(page.selectedSeriesAlarmBadge.value).toEqual({ features: [], state: undefined })
    expect(fetch).not.toHaveBeenCalled()
    findMatches.mockRestore()
  })

  it('leaves selectable rows unfiltered for an active group with empty seriesIds', () => {
    const alarms = useAlarmsStore()
    alarms.groups = [group('empty', [])]
    const connections = useConnectionsStore()
    connections.connections = [row(A), row(REVERSE)]
    const page = extractActualPageConsumers(alarms, connections, 'empty')
    expect(page.filteredByAlarm.value.map(({ uci: id }) => id)).toEqual([A, REVERSE])
  })

  it('preserves the page exact-ID row fast path and passes the precise empty selected ID to the badge API', () => {
    const alarms = useAlarmsStore()
    alarms.groups = [group('direct', ['', 'malformed/id'])]
    const connections = useConnectionsStore()
    const rowQuery = vi.spyOn(alarms, 'hasAlarmForSeries')
    const badgeQuery = vi.spyOn(alarms, 'getSelectedSeriesAlarmBadge')
    const page = extractActualPageConsumers(alarms, connections)

    expect(page.isAnomalous('')).toBe(true)
    expect(page.isAnomalous('malformed/id')).toBe(true)
    expect(rowQuery).not.toHaveBeenCalled()
    expect(page.selectedSeriesAlarmBadge.value).toEqual({ features: [], state: undefined })
    expect(badgeQuery).toHaveBeenCalledWith([''])
  })

  it('keeps the page badge first-member rule and considers inactive groups without detail requests', () => {
    const alarms = useAlarmsStore()
    const target = group('first-no-evidence', [A, A_ROTATED])
    const inactive = group('inactive', [A_ROTATED], { is_active: false })
    alarms.groups = [target, inactive]
    alarms.affectedFeaturesByGroup = {
      'first-no-evidence': {
        features: [],
        state: undefined,
        bySeries: { [A_ROTATED]: { features: ['must-not-fall-through'], state: 'NoBounds', rhythmAnomaly: false } },
      },
      inactive: {
        features: [],
        state: undefined,
        bySeries: { [A_ROTATED]: { features: ['inactive-feature'], state: 'NoBounds', rhythmAnomaly: false } },
      },
    }
    const connections = useConnectionsStore()
    connections.selectConnection(A_ROTATED)
    const fetch = vi.fn()
    vi.stubGlobal('$fetch', fetch)
    const page = extractActualPageConsumers(alarms, connections)

    expect(page.selectedSeriesAlarmBadge.value).toEqual({
      features: ['inactive-feature'],
      state: 'NoBounds',
    })
    expect(fetch).not.toHaveBeenCalled()
  })

  it('preserves falsy first matching members, evidence order, and NoBounds priority through the page badge', () => {
    const emptyEquivalent = '/////////'
    const alarms = useAlarmsStore()
    const first = group('falsy-first', ['', emptyEquivalent])
    const second = group('bound', [A])
    const third = group('no-bounds', [REVERSE], { is_active: false })
    const groups = [first, second, third]
    alarms.groups = groups
    alarms.affectedFeaturesByGroup = {
      'falsy-first': {
        features: [],
        state: undefined,
        bySeries: { [emptyEquivalent]: { features: ['must-not-appear'], state: 'NoBounds', rhythmAnomaly: false } },
      },
      bound: {
        features: [],
        state: undefined,
        bySeries: { [A]: { features: ['first', 'shared'], state: 'BoundViolation', rhythmAnomaly: false } },
      },
      'no-bounds': {
        features: [],
        state: undefined,
        bySeries: { [REVERSE]: { features: ['last', 'shared'], state: 'NoBounds', rhythmAnomaly: false } },
      },
    }
    const connections = useConnectionsStore()
    connections.selectConnection(emptyEquivalent)
    const page = extractActualPageConsumers(alarms, connections)
    const selectedIds = [emptyEquivalent, A, REVERSE]
    expect(alarms.getSelectedSeriesAlarmBadge(selectedIds)).toEqual(
      slowSelectedSeriesAlarmBadge(groups, alarms.affectedFeaturesByGroup, selectedIds),
    )
    expect(alarms.getSelectedSeriesAlarmBadge(selectedIds)).toEqual({ features: ['first', 'shared', 'last'], state: 'NoBounds' })
    expect(page.selectedSeriesAlarmBadge.value).toEqual(
      slowSelectedSeriesAlarmBadge(groups, alarms.affectedFeaturesByGroup, [emptyEquivalent]),
    )
    expect(page.selectedSeriesAlarmBadge.value).toEqual({ features: [], state: undefined })
    connections.selectConnection(REVERSE)
    expect(page.selectedSeriesAlarmBadge.value).toEqual(
      slowSelectedSeriesAlarmBadge(groups, alarms.affectedFeaturesByGroup, [REVERSE]),
    )
    expect(page.selectedSeriesAlarmBadge.value).toEqual({ features: ['first', 'shared', 'last'], state: 'NoBounds' })
  })

  it('refreshes consumer results on replacement, member edits, window changes, and reset', () => {
    const alarms = useAlarmsStore()
    const connections = useConnectionsStore()
    const other = uci('0a:00:00:00:00:01', '0c:00:00:00:00:02', '10.9.0.1', '10.9.0.2', '80', '443')
    connections.connections = [row(A), row(other)]
    const selected = group('selected', [A])
    alarms.groups = [selected]
    const page = extractActualPageConsumers(alarms, connections, 'selected')
    const firstIndex = alarms.alarmSeriesGroupIndex
    expect(page.filteredByAlarm.value.map(({ uci: id }) => id)).toEqual([A])
    expect(page.isAnomalous(other)).toBe(false)

    alarms.groups[0]!.series_ids.push(other)
    expect(page.filteredByAlarm.value.map(({ uci: id }) => id)).toEqual([A, other])
    expect(page.isAnomalous(other)).toBe(true)
    const memberIndex = alarms.alarmSeriesGroupIndex
    expect(memberIndex).not.toBe(firstIndex)

    alarms.applyGroupsPage({ data: [group('selected', [other])], row_count: 1 }, { append: false })
    expect(page.filteredByAlarm.value.map(({ uci: id }) => id)).toEqual([other])
    const replacementIndex = alarms.alarmSeriesGroupIndex
    expect(replacementIndex).not.toBe(memberIndex)

    alarms.groupsQueryWindow = 'replacement-window'
    expect(page.filteredByAlarm.value.map(({ uci: id }) => id)).toEqual([other])
    const windowIndex = alarms.alarmSeriesGroupIndex
    expect(windowIndex).not.toBe(replacementIndex)

    alarms.$reset()
    expect(alarms.getGroupsForSeries([other])).toEqual([])
    expect(page.filteredByAlarm.value.map(({ uci: id }) => id)).toEqual([A, other])
    expect(page.isAnomalous(other)).toBe(false)
    expect(alarms.alarmSeriesGroupIndex).not.toBe(windowIndex)
  })

  it('verifies distributed base and absence output with the real ordered index and no pairwise scan', () => {
    const size = 650
    const base = Array.from({ length: size }, (_, index) => uci(
      `02:00:${(index >> 16).toString(16).padStart(2, '0')}:${(index >> 8 & 255).toString(16).padStart(2, '0')}:${(index & 255).toString(16).padStart(2, '0')}:01`,
      '04:00:00:00:00:01',
      `10.1.${index >> 8}.${index & 255}`,
      '10.255.0.1',
      String(index + 1000),
      '443',
    ))
    const absent = Array.from({ length: size }, (_, index) => uci(
      `06:00:${(index >> 16).toString(16).padStart(2, '0')}:${(index >> 8 & 255).toString(16).padStart(2, '0')}:${(index & 255).toString(16).padStart(2, '0')}:02`,
      '08:00:00:00:00:03',
      `10.2.${index >> 8}.${index & 255}`,
      '10.254.0.1',
      String(index + 5000),
      '8443',
    ))
    const selectable = base.map((seriesId) => row(seriesId))
    const seriesIds = [...base, ...absent]
    const selectedGroup = group('distributed-loaded', seriesIds)
    const selectedIndex = new AlarmSeriesGroupIndex([selectedGroup])
    const before = selectable.map((connection) => ({ ...connection }))
    const verificationDeltas: number[] = []
    const originalFindFirstMatch = OrderedAlarmSeriesIndex.prototype.findFirstMatch
    const findFirstMatch = vi.spyOn(OrderedAlarmSeriesIndex.prototype, 'findFirstMatch').mockImplementation(function (
      this: OrderedAlarmSeriesIndex,
      query: string,
      orientation?: SeriesMatchOrientation,
    ) {
      const beforeCount = this.candidateVerifications
      const result = originalFindFirstMatch.call(this, query, orientation)
      verificationDeltas.push(this.candidateVerifications - beforeCount)
      return result
    })
    try {
      const actual = indexedAlarmFilteredConnections(selectable, seriesIds, () => false, (connection) =>
        selectedIndex.findMembersForGroup(selectedGroup, [connection.uci], 'query-left').length > 0,
      )
      expect(actual).toEqual(alarmFilteredConnections(selectable, seriesIds, () => false))
      expect(actual).toHaveLength(size * 2)
      expect(selectable).toEqual(before)
      expect(actual.slice(0, size).every((connection, index) => connection === selectable[index])).toBe(true)
      expect(findFirstMatch).toHaveBeenCalledTimes(size * 2)
      expect(verificationDeltas.reduce((total, count) => total + count, 0)).toBe(size)
      expect(selectedIndex.candidateVerifications).toBe(size)
      expect(verificationDeltas.every((count) => count === 0 || count === 1)).toBe(true)
    } finally {
      findFirstMatch.mockRestore()
    }
  })
})
