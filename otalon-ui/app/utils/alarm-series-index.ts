import { portCollapseBaseKey, matchesPortCollapseSibling } from '~/utils/uci'

export type SeriesMatchOrientation = 'indexed-left' | 'query-left'

export interface AlarmSeriesReference {
  ordinal: number
  seriesId: string
}

interface UciParts {
  sourceMac: string
  destinationMac: string
  reverseTuple: string
}

interface ReverseBucket {
  sourceMac: Map<string, number[]>
  destinationMac: Map<string, number[]>
}

function splitUci(seriesId: string): string[] {
  const parts = seriesId.split('/')
  while (parts.length < 9) parts.push('')
  return parts
}

function reverseParts(seriesId: string): UciParts {
  const parts = splitUci(seriesId)
  return {
    sourceMac: parts[0] ?? '',
    destinationMac: parts[1] ?? '',
    reverseTuple: JSON.stringify([parts[2], parts[3], parts[4], parts[5], parts[8]]),
  }
}

function isLooseUnicastMac(mac: string): boolean {
  if (!mac) return false
  if (mac.toLowerCase() === 'ff:ff:ff:ff:ff:ff') return false
  const firstOctet = Number.parseInt(mac.split(':')[0] ?? '', 16)
  return Number.isFinite(firstOctet) && (firstOctet & 0x01) === 0
}

function addToBucket(bucket: Map<string, number[]>, key: string, ordinal: number): void {
  const ordinals = bucket.get(key)
  if (ordinals) ordinals.push(ordinal)
  else bucket.set(key, [ordinal])
}

/**
 * Appendable ordered identity index. Every candidate is verified by the
 * unchanged matcher, with diagnostics counting only those actual calls.
 */
export class OrderedAlarmSeriesIndex {
  private readonly seriesIds: string[] = []
  private readonly exact = new Map<string, number[]>()
  private readonly base = new Map<string, number[]>()
  private readonly reverse = new Map<string, ReverseBucket>()
  private verificationCount = 0
  private readonly onVerification: (() => void) | undefined

  /**
   * @param seriesIds - Initial ordered identities.
   * @param onVerification - Optional diagnostic observer, called after actual
   *   matcher verifications were counted or the counter was reset.
   */
  constructor(seriesIds: readonly string[] = [], onVerification?: () => void) {
    this.onVerification = onVerification
    for (const seriesId of seriesIds) this.append(seriesId)
  }

  get size(): number {
    return this.seriesIds.length
  }

  get candidateVerifications(): number {
    return this.verificationCount
  }

  resetCandidateVerifications(): void {
    this.verificationCount = 0
    this.onVerification?.()
  }

  append(seriesId: string): AlarmSeriesReference {
    const ordinal = this.seriesIds.length
    this.seriesIds.push(seriesId)
    addToBucket(this.exact, seriesId, ordinal)
    addToBucket(this.base, portCollapseBaseKey(seriesId), ordinal)

    const parts = reverseParts(seriesId)
    let bucket = this.reverse.get(parts.reverseTuple)
    if (!bucket) {
      bucket = { sourceMac: new Map(), destinationMac: new Map() }
      this.reverse.set(parts.reverseTuple, bucket)
    }
    addToBucket(bucket.sourceMac, parts.sourceMac, ordinal)
    addToBucket(bucket.destinationMac, parts.destinationMac, ordinal)
    return { ordinal, seriesId }
  }

  findMatches(
    query: string,
    orientation: SeriesMatchOrientation = 'indexed-left',
  ): AlarmSeriesReference[] {
    const candidates = this.candidateOrdinals(query)
    const matches: AlarmSeriesReference[] = []
    const verificationsBefore = this.verificationCount
    for (const ordinal of candidates) {
      const indexedId = this.seriesIds[ordinal]
      if (indexedId === undefined) continue
      this.verificationCount += 1
      const matchesInOrientation = orientation === 'indexed-left'
        ? matchesPortCollapseSibling(indexedId, query)
        : matchesPortCollapseSibling(query, indexedId)
      if (matchesInOrientation) matches.push({ ordinal, seriesId: indexedId })
    }
    if (this.verificationCount !== verificationsBefore) this.onVerification?.()
    return matches
  }

  findFirstMatch(
    query: string,
    orientation: SeriesMatchOrientation = 'indexed-left',
  ): AlarmSeriesReference | undefined {
    const verificationsBefore = this.verificationCount
    try {
      for (const ordinal of this.candidateOrdinals(query)) {
        const indexedId = this.seriesIds[ordinal]
        if (indexedId === undefined) continue
        this.verificationCount += 1
        const matchesInOrientation = orientation === 'indexed-left'
          ? matchesPortCollapseSibling(indexedId, query)
          : matchesPortCollapseSibling(query, indexedId)
        if (matchesInOrientation) return { ordinal, seriesId: indexedId }
      }
      return undefined
    } finally {
      if (this.verificationCount !== verificationsBefore) this.onVerification?.()
    }
  }

  private candidateOrdinals(query: string): number[] {
    const candidates = new Set<number>()
    for (const ordinal of this.exact.get(query) ?? []) candidates.add(ordinal)
    for (const ordinal of this.base.get(portCollapseBaseKey(query)) ?? []) candidates.add(ordinal)

    const queryParts = splitUci(query)
    const querySourceMac = queryParts[0] ?? ''
    const queryDestinationMac = queryParts[1] ?? ''
    if (
      isLooseUnicastMac(querySourceMac) &&
      isLooseUnicastMac(queryDestinationMac)
    ) {
      const reverseTuple = JSON.stringify([
        queryParts[2],
        queryParts[3],
        queryParts[5],
        queryParts[4],
        queryParts[8],
      ])
      const bucket = this.reverse.get(reverseTuple)
      if (
        bucket &&
        isLooseUnicastMac(querySourceMac) &&
        isLooseUnicastMac(queryDestinationMac)
      ) {
        for (const ordinal of bucket.sourceMac.get(queryDestinationMac) ?? []) candidates.add(ordinal)
        for (const ordinal of bucket.destinationMac.get(querySourceMac) ?? []) candidates.add(ordinal)
      }
    }

    return [...candidates].sort((left, right) => left - right)
  }
}

export interface AlarmSeriesGroup {
  readonly series_ids: readonly string[]
}

export interface AlarmGroupMemberReference<Group extends AlarmSeriesGroup> {
  group: Group
  groupOrdinal: number
  memberId: string
  memberOrdinal: number
}

/** Immutable group/member ordinal facade over an ordered identity snapshot. */
export class AlarmSeriesGroupIndex<Group extends AlarmSeriesGroup> {
  private readonly groups: readonly Group[]
  private readonly memberIndex: OrderedAlarmSeriesIndex
  private readonly memberLocations: Array<{ groupOrdinal: number; memberOrdinal: number }>
  private readonly memberIds: string[]
  private readonly memberOrdinalsByGroup: number[][]
  private readonly groupOrdinalsByReference = new Map<Group, number[]>()

  constructor(groups: readonly Group[], onVerification?: () => void) {
    this.groups = [...groups]
    this.memberLocations = []
    this.memberIds = []
    this.memberOrdinalsByGroup = this.groups.map(() => [])
    const members: string[] = []
    this.groups.forEach((group, groupOrdinal) => {
      const references = this.groupOrdinalsByReference.get(group) ?? []
      references.push(groupOrdinal)
      this.groupOrdinalsByReference.set(group, references)
      group.series_ids.forEach((seriesId, memberOrdinal) => {
        const ordinal = members.length
        members.push(seriesId)
        this.memberIds.push(seriesId)
        this.memberLocations.push({ groupOrdinal, memberOrdinal })
        this.memberOrdinalsByGroup[groupOrdinal]?.push(ordinal)
      })
    })
    this.memberIndex = new OrderedAlarmSeriesIndex(members, onVerification)
  }

  get candidateVerifications(): number {
    return this.memberIndex.candidateVerifications
  }

  resetCandidateVerifications(): void {
    this.memberIndex.resetCandidateVerifications()
  }

  /** Return groups in source order with each group's earliest matching member. */
  findGroupsForSeries(selectedIds: readonly string[]): AlarmGroupMemberReference<Group>[] {
    const matchedMembers = new Set<number>()
    for (const selectedId of new Set(selectedIds)) {
      for (const match of this.memberIndex.findMatches(selectedId, 'indexed-left')) {
        matchedMembers.add(match.ordinal)
      }
    }

    const firstByGroup = new Map<number, number>()
    for (const ordinal of matchedMembers) {
      const location = this.memberLocations[ordinal]
      if (!location) continue
      const first = firstByGroup.get(location.groupOrdinal)
      if (first === undefined || location.memberOrdinal < first) {
        firstByGroup.set(location.groupOrdinal, location.memberOrdinal)
      }
    }

    const result: AlarmGroupMemberReference<Group>[] = []
    for (const [groupOrdinal, memberOrdinal] of firstByGroup) {
      const group = this.groups[groupOrdinal]
      const ordinal = this.memberOrdinalsByGroup[groupOrdinal]?.[memberOrdinal]
      const memberId = ordinal === undefined ? undefined : this.memberIds[ordinal]
      if (group && memberId !== undefined) {
        result.push({ group, groupOrdinal, memberId, memberOrdinal })
      }
    }
    return result.sort((left, right) => left.groupOrdinal - right.groupOrdinal)
  }

  /** Return each matching member of one group, preserving its member order. */
  findMembersForGroup(
    group: Group,
    selectedIds: readonly string[],
    orientation: SeriesMatchOrientation = 'indexed-left',
  ): AlarmGroupMemberReference<Group>[] {
    if (selectedIds.length === 0) return []
    const groupOrdinals = new Set(this.groupOrdinalsByReference.get(group) ?? [])
    if (groupOrdinals.size === 0) return []

    const matched = new Set<number>()
    for (const selectedId of new Set(selectedIds)) {
      for (const match of this.memberIndex.findMatches(selectedId, orientation)) {
        const location = this.memberLocations[match.ordinal]
        if (location && groupOrdinals.has(location.groupOrdinal)) matched.add(match.ordinal)
      }
    }

    return [...matched].sort((left, right) => left - right).flatMap((ordinal) => {
      const location = this.memberLocations[ordinal]
      const matchedGroup = location ? this.groups[location.groupOrdinal] : undefined
      const memberId = this.memberIds[ordinal]
      return location && matchedGroup && memberId !== undefined
        ? [{ group: matchedGroup, groupOrdinal: location.groupOrdinal, memberId, memberOrdinal: location.memberOrdinal }]
        : []
    })
  }
}
