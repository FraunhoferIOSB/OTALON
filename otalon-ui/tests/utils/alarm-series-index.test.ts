import { describe, expect, it } from 'vitest'

import { getGroupsForSeries, getSelectedSeriesAlarmBadge } from '~/utils/alarm-badge'
import { AlarmSeriesGroupIndex, OrderedAlarmSeriesIndex } from '~/utils/alarm-series-index'
import type { AlarmSeriesGroup } from '~/utils/alarm-series-index'
import { alarmFilteredConnections, matchesPortCollapseSibling, parseUciToConnection } from '~/utils/uci'
import type { AnomalyGroupItem } from '~/types/api'
import type { Connection } from '~/types/golden-data'

type TestGroup = AlarmSeriesGroup & { id: string }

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

const FORWARD_A = uci('02:00:00:00:00:01', '04:00:00:00:00:02', '10.0.0.1', '10.0.0.2', '111', '222')
const FORWARD_B = uci('02:00:00:00:00:01', '04:00:00:00:00:02', '10.0.0.1', '10.0.0.2', '333', '444')
const REVERSE_FULL = uci('04:00:00:00:00:02', '02:00:00:00:00:01', '10.0.0.2', '10.0.0.1', '222', '111')

function group(id: string, series_ids: string[]): TestGroup {
  return { id, series_ids }
}

function naiveMatches(seriesIds: readonly string[], query: string, indexedLeft: boolean): number[] {
  const ordinals: number[] = []
  seriesIds.forEach((seriesId, ordinal) => {
    if (indexedLeft ? matchesPortCollapseSibling(seriesId, query) : matchesPortCollapseSibling(query, seriesId)) {
      ordinals.push(ordinal)
    }
  })
  return ordinals
}

describe('OrderedAlarmSeriesIndex', () => {
  it('indexes exact and base matches for empty, non-UCI, short, malformed, and extra-segment identifiers', () => {
    const pairs: Array<[string, string]> = [
      ['', ''],
      ['mac_traffic:abc', 'mac_traffic:abc'],
      ['short', 'short///////'],
      ['bad/mac/value', 'bad/mac/value////one/two/'],
      ['a/b/c/d/e/f/one/two/proto/ignored-a', 'a/b/c/d/e/f/three/four/proto/ignored-b'],
    ]

    for (const [left, right] of pairs) {
      const index = new OrderedAlarmSeriesIndex([left])
      expect(matchesPortCollapseSibling(left, right)).toBe(true)
      expect(index.findMatches(right).map((match) => match.ordinal)).toEqual([0])
    }

    const malformedUnicast = '2garbage:aa/4also:bb/vlan/IPv4/src/dst/1/2/stack'
    const malformedIndex = new OrderedAlarmSeriesIndex([malformedUnicast])
    expect(malformedIndex.findMatches(malformedUnicast)).toHaveLength(1)
  })

  it('retains direct concrete-port rotation and exact argument orientation', () => {
    const index = new OrderedAlarmSeriesIndex([FORWARD_A, FORWARD_B])
    expect(matchesPortCollapseSibling(FORWARD_A, FORWARD_B)).toBe(true)
    expect(index.findMatches(FORWARD_B, 'indexed-left').map((match) => match.seriesId)).toEqual([FORWARD_A, FORWARD_B])
    expect(index.findMatches(FORWARD_B, 'query-left').map((match) => match.seriesId)).toEqual([FORWARD_A, FORWARD_B])
  })

  it('retrieves full reversal and either one-shared-MAC branch, with literal tuple matching', () => {
    const query = FORWARD_A
    const reverseOneSource = uci('06:00:00:00:00:03', '02:00:00:00:00:01', '10.0.0.2', '10.0.0.1', '222', '111')
    const reverseOneDestination = uci('04:00:00:00:00:02', '08:00:00:00:00:04', '10.0.0.2', '10.0.0.1', '222', '111')
    const index = new OrderedAlarmSeriesIndex([REVERSE_FULL, reverseOneSource, reverseOneDestination])

    expect(index.findMatches(query).map((match) => match.ordinal)).toEqual([0, 1, 2])
    for (const candidate of [REVERSE_FULL, reverseOneSource, reverseOneDestination]) {
      expect(matchesPortCollapseSibling(candidate, query)).toBe(true)
      expect(matchesPortCollapseSibling(query, candidate)).toBe(true)
    }

    const negatives = [
      uci('04:00:00:00:00:02', '02:00:00:00:00:01', '10.0.0.2', '10.0.0.1', '222', '111', { vlan: 'vlan-2' }),
      uci('04:00:00:00:00:02', '02:00:00:00:00:01', '10.0.0.2', '10.0.0.1', '222', '111', { ipProtocol: 'ipv4' }),
      uci('04:00:00:00:00:02', '02:00:00:00:00:01', '10.0.0.9', '10.0.0.1', '222', '111'),
      uci('04:00:00:00:00:02', '02:00:00:00:00:01', '10.0.0.2', '10.0.0.1', '222', '111', { stack: 'ethernet:IPv4:UDP' }),
    ]
    for (const candidate of negatives) {
      expect(matchesPortCollapseSibling(candidate, query)).toBe(false)
      expect(new OrderedAlarmSeriesIndex([candidate]).findMatches(query)).toEqual([])
    }
  })

  it('uses mirrored wildcard ports on either pair and rejects wrong concrete mirrored ports', () => {
    const cases: Array<[string, string]> = [
      [uci('02:00:00:00:00:01', '04:00:00:00:00:02', '10.0.0.1', '10.0.0.2', '*', '222'), REVERSE_FULL],
      [FORWARD_A, uci('04:00:00:00:00:02', '02:00:00:00:00:01', '10.0.0.2', '10.0.0.1', '222', '*')],
      [uci('02:00:00:00:00:01', '04:00:00:00:00:02', '10.0.0.1', '10.0.0.2', '111', '*'), REVERSE_FULL],
      [FORWARD_A, uci('04:00:00:00:00:02', '02:00:00:00:00:01', '10.0.0.2', '10.0.0.1', '*', '111')],
    ]
    for (const [left, right] of cases) {
      expect(matchesPortCollapseSibling(left, right)).toBe(true)
      expect(new OrderedAlarmSeriesIndex([right]).findMatches(left)).toHaveLength(1)
    }

    const wrongPorts = uci('04:00:00:00:00:02', '02:00:00:00:00:01', '10.0.0.2', '10.0.0.1', '999', '888')
    expect(matchesPortCollapseSibling(FORWARD_A, wrongPorts)).toBe(false)
    expect(new OrderedAlarmSeriesIndex([wrongPorts]).findMatches(FORWARD_A)).toEqual([])
  })

  it('keeps reverse MAC equality literal and applies the matcher loose unicast gate only to reversal', () => {
    const looselyParsed = uci('2junk:src', '4junk:dst', '10.0.0.1', '10.0.0.2', '1', '2')
    const looselyParsedReverse = uci('4junk:dst', '2junk:src', '10.0.0.2', '10.0.0.1', '2', '1')
    expect(matchesPortCollapseSibling(looselyParsed, looselyParsedReverse)).toBe(true)
    expect(new OrderedAlarmSeriesIndex([looselyParsedReverse]).findMatches(looselyParsed)).toHaveLength(1)

    const multicast = uci('01:00:00:00:00:01', '02:00:00:00:00:02', '10.0.0.1', '10.0.0.2', '1', '2')
    const multicastReverse = uci('02:00:00:00:00:02', '01:00:00:00:00:01', '10.0.0.2', '10.0.0.1', '2', '1')
    const broadcast = uci('02:00:00:00:00:01', 'ff:ff:ff:ff:ff:ff', '10.0.0.1', '10.0.0.2', '1', '2')
    const broadcastReverse = uci('ff:ff:ff:ff:ff:ff', '02:00:00:00:00:01', '10.0.0.2', '10.0.0.1', '2', '1')
    for (const [left, right] of [[multicast, multicastReverse], [broadcast, broadcastReverse]]) {
      expect(matchesPortCollapseSibling(left, right)).toBe(false)
      expect(new OrderedAlarmSeriesIndex([right]).findMatches(left)).toEqual([])
    }

    const directMulticast = uci('01:00:00:00:00:01', '01:00:00:00:00:02', '10.0.0.1', '10.0.0.2', '1', '2')
    const directRotated = uci('01:00:00:00:00:01', '01:00:00:00:00:02', '10.0.0.1', '10.0.0.2', '3', '4')
    expect(new OrderedAlarmSeriesIndex([directMulticast]).findMatches(directRotated)).toHaveLength(1)
  })

  it('retains duplicate ordinals, append order, nonmutation, and resettable actual-call diagnostics', () => {
    const original = [FORWARD_A, FORWARD_A, FORWARD_B]
    const before = [...original]
    const index = new OrderedAlarmSeriesIndex(original)
    expect(index.findMatches(FORWARD_A).map(({ ordinal }) => ordinal)).toEqual([0, 1, 2])
    expect(index.candidateVerifications).toBe(3)
    index.resetCandidateVerifications()
    expect(index.candidateVerifications).toBe(0)
    expect(index.append('different')).toEqual({ ordinal: 3, seriesId: 'different' })
    expect(index.size).toBe(4)
    expect(original).toEqual(before)
  })

  it('differentially matches a seeded mixed matrix in both oracle orientations', () => {
    let state = 0x5eed1234
    const next = (): number => {
      state = (Math.imul(state, 1664525) + 1013904223) >>> 0
      return state
    }
    const ids: string[] = [FORWARD_A, FORWARD_B, REVERSE_FULL, '', 'non-uci', 'short/id', 'x/y/z/a/b/c/d/e/f/extra']
    for (let i = 0; i < 120; i += 1) {
      const host = next() % 32
      const port = next() % 65536
      ids.push(uci(
        `02:00:00:00:${(host >> 8).toString(16).padStart(2, '0')}:${(host & 255).toString(16).padStart(2, '0')}`,
        `04:00:00:00:${((host + 1) >> 8).toString(16).padStart(2, '0')}:${((host + 1) & 255).toString(16).padStart(2, '0')}`,
        `10.1.${host >> 8}.${host & 255}`,
        `10.2.${host >> 8}.${host & 255}`,
        String(port),
        String((port + 17) % 65536),
        { vlan: `vlan-${next() % 4}`, stack: `Ethernet:IPv4:${next() % 2 ? 'UDP' : 'TCP'}` },
      ))
    }
    const index = new OrderedAlarmSeriesIndex(ids)
    const queries = [...ids.slice(0, 20), FORWARD_A, REVERSE_FULL, 'missing/query']
    for (const query of queries) {
      for (const orientation of ['indexed-left', 'query-left'] as const) {
        expect(index.findMatches(query, orientation).map((match) => match.ordinal)).toEqual(
          naiveMatches(ids, query, orientation === 'indexed-left'),
        )
      }
    }
  })

  it('counts real verifier calls in distributed buckets and the same-key worst case', () => {
    const distributed = Array.from({ length: 300 }, (_, i) =>
      uci(`02:00:00:00:${(i >> 8).toString(16).padStart(2, '0')}:${(i & 255).toString(16).padStart(2, '0')}`,
        '04:00:00:00:00:01', `10.0.${i >> 8}.${i & 255}`, '10.255.0.1', String(i), '80'),
    )
    const distributedIndex = new OrderedAlarmSeriesIndex(distributed)
    const distributedCalls = new Set<number>()
    for (let i = 0; i < 30; i += 1) {
      const query = distributed[i * 3]
      if (!query) continue
      const start = distributedIndex.candidateVerifications
      expect(distributedIndex.findMatches(query).map(({ ordinal }) => ordinal)).toEqual(naiveMatches(distributed, query, true))
      distributedCalls.add(distributedIndex.candidateVerifications - start)
    }
    expect(distributedCalls).toEqual(new Set([1]))

    const sameKey = Array.from({ length: 80 }, (_, i) =>
      uci('02:00:00:00:00:01', '04:00:00:00:00:02', '10.0.0.1', '10.0.0.2', String(i), String(i + 1)),
    )
    const sameKeyIndex = new OrderedAlarmSeriesIndex(sameKey)
    const before = sameKeyIndex.candidateVerifications
    expect(sameKeyIndex.findMatches(FORWARD_A).map(({ ordinal }) => ordinal)).toEqual(naiveMatches(sameKey, FORWARD_A, true))
    expect(sameKeyIndex.candidateVerifications - before).toBe(80)
  })
})

describe('AlarmSeriesGroupIndex', () => {
  it('returns original groups in order and the earliest member across all selected ids', () => {
    const first = group('first', [FORWARD_B, FORWARD_A])
    const second = group('second', ['unrelated', FORWARD_A])
    const third = group('third', [REVERSE_FULL])
    const source = [first, second, third]
    const sourceSnapshot = source.map((item) => ({ ...item, series_ids: [...item.series_ids] }))
    const index = new AlarmSeriesGroupIndex(source)
    const matches = index.findGroupsForSeries([FORWARD_A, FORWARD_B])

    expect(matches.map((match) => match.group)).toEqual([first, second, third])
    expect(matches[0]).toMatchObject({ group: first, groupOrdinal: 0, memberId: FORWARD_B, memberOrdinal: 0 })
    expect(matches[1]).toMatchObject({ group: second, groupOrdinal: 1, memberId: FORWARD_A, memberOrdinal: 1 })
    expect(matches[2]).toMatchObject({ group: third, groupOrdinal: 2, memberId: REVERSE_FULL, memberOrdinal: 0 })
    expect(source).toEqual(sourceSnapshot)
    expect(index.findGroupsForSeries([FORWARD_A]).map((match) => match.group)).toEqual(
      getGroupsForSeries(source as unknown as AnomalyGroupItem[], [FORWARD_A]),
    )
  })

  it('preserves duplicate group references and duplicate member ordinals without sorting source arrays', () => {
    const duplicate = group('duplicate', [FORWARD_A, FORWARD_A, REVERSE_FULL])
    const source = [duplicate, duplicate]
    const index = new AlarmSeriesGroupIndex(source)
    const matches = index.findGroupsForSeries([FORWARD_A])
    expect(matches.map((match) => match.groupOrdinal)).toEqual([0, 1])
    expect(matches.map((match) => match.memberOrdinal)).toEqual([0, 0])
    expect(duplicate.series_ids).toEqual([FORWARD_A, FORWARD_A, REVERSE_FULL])
  })

  it('keeps the first matching member even when empty or missing evidence', () => {
    const emptyFirst = group('empty-first', ['', '/////////extra'])
    const evidenceFirst = group('evidence-first', [FORWARD_A, FORWARD_B])
    const groups = [emptyFirst, evidenceFirst]
    const index = new AlarmSeriesGroupIndex(groups)
    expect(index.findGroupsForSeries(['/////////extra', FORWARD_A, FORWARD_B]).map((match) => match.memberId)).toEqual([
      '', FORWARD_A,
    ])

    const badgeGroup = group('badge', [FORWARD_A, FORWARD_B]) as unknown as AnomalyGroupItem
    const evidence = {
      badge: { bySeries: { [FORWARD_B]: { features: ['later_feature'], state: 'BoundViolation' as const } } },
    }
    expect(getSelectedSeriesAlarmBadge([badgeGroup], evidence, [FORWARD_B, FORWARD_A])).toEqual({
      features: [],
      state: undefined,
    })
    expect(getSelectedSeriesAlarmBadge([badgeGroup], {
      badge: {
        bySeries: {
          [FORWARD_A]: { features: ['first_feature'], state: 'BoundViolation' as const },
          [FORWARD_B]: { features: ['later_feature'], state: 'NoBounds' as const },
        },
      },
    }, [FORWARD_A, FORWARD_B])).toEqual({ features: ['first_feature'], state: 'BoundViolation' })
  })

  it('keeps identity results independent of feature-cache insertion and state aggregation', () => {
    const groups = [group('g1', [FORWARD_A]), group('g2', [FORWARD_B])] as unknown as AnomalyGroupItem[]
    const index = new AlarmSeriesGroupIndex(groups)
    const selected = [FORWARD_A, FORWARD_B]
    const before = index.findGroupsForSeries(selected)
    expect(getSelectedSeriesAlarmBadge(groups, {}, selected)).toEqual({ features: [], state: undefined })

    const affected = {
      g1: { bySeries: { [FORWARD_A]: { features: ['packet_count'], state: 'BoundViolation' as const } } },
      g2: { bySeries: { [FORWARD_B]: { features: ['packet_count', 'duration'], state: 'NoBounds' as const } } },
    }
    expect(getSelectedSeriesAlarmBadge(groups, affected, selected)).toEqual({
      features: ['packet_count', 'duration'],
      state: 'NoBounds',
    })
    expect(index.findGroupsForSeries(selected)).toEqual(before)
  })

  it('differentially preserves evolving silent-row order without transitive closure', () => {
    const a = FORWARD_A
    const b = FORWARD_B
    const c = uci('04:00:00:00:00:02', '02:00:00:00:00:01', '10.0.0.2', '10.0.0.1', '444', '333')
    expect(matchesPortCollapseSibling(a, b)).toBe(true)
    expect(matchesPortCollapseSibling(b, c)).toBe(true)
    expect(matchesPortCollapseSibling(a, c)).toBe(false)

    const accepted = new OrderedAlarmSeriesIndex()
    const indexedSilent: string[] = []
    for (const seriesId of [a, b, c]) {
      if (!seriesId.includes('/')) continue
      if (accepted.findFirstMatch(seriesId, 'indexed-left')) continue
      indexedSilent.push(seriesId)
      accepted.append(seriesId)
    }
    const slowSilent = alarmFilteredConnections([], [a, b, c], () => false).map((connection) => connection.uci)
    expect(indexedSilent).toEqual([a, c])
    expect(indexedSilent).toEqual(slowSilent)
    expect(accepted.findFirstMatch(c, 'indexed-left')?.seriesId).toBe(c)
    expect(accepted.findFirstMatch(c, 'query-left')?.seriesId).toBe(c)
  })

  it('differentially selects alarm-filtered base rows against the unchanged helper', () => {
    const selectable: Connection[] = [parseUciToConnection({ uci: FORWARD_B }, 'live')]
    const selected = [FORWARD_A, REVERSE_FULL, 'mac_traffic:sample']
    const groups = new AlarmSeriesGroupIndex([group('filter', selected)])
    const indexedIds = groups.findGroupsForSeries([selectable[0]?.uci ?? '']).map((match) => match.memberId)
    const slowRows = alarmFilteredConnections(selectable, selected, () => false)
    expect(indexedIds).toContain(FORWARD_A)
    expect(slowRows.map((connection) => connection.uci)).toEqual([FORWARD_B, REVERSE_FULL])
    expect(slowRows[1]?.presence).toBe('silent')
  })
})
