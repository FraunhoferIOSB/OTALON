/**
 * Exact-ID alarm group read: `alarmsStore.fetchGroupById`.
 *
 * Only the `$fetch` transport is replaced. The REAL store action runs, so the
 * encoded route, the direct `AnomalyGroupItem` envelope, failure propagation and
 * the guarantee that the general Alarms state is never polluted are all verified
 * against the actual implementation.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'

import { useAlarmsStore } from '~/stores/alarmsStore'
import type { AnomalyGroupItem } from '~/types/api'
import { GOLDEN_ALARM_GROUPS } from '../mocks/golden-data'

const EXPLICIT_ID = '00000000-0000-0000-0000-0000000000aa'

function explicitGroup(id = EXPLICIT_ID): AnomalyGroupItem {
  return {
    ...(GOLDEN_ALARM_GROUPS[0] as AnomalyGroupItem),
    id,
    series_ids: ['02:00:00:00:00:01/02:00:00:00:00:02/0/6/192.0.2.1/192.0.2.2/1000/502/Ethernet:IP:TCP', '1513662987'],
    protocols: [null, 'Ethernet:ARP'],
  }
}

function httpError(status: number, message: string): Error & { status: number; statusCode: number } {
  return Object.assign(new Error(message), { status, statusCode: status, response: { status } })
}

type FetchHandler = (url: string, options?: unknown) => Promise<unknown>

function stubFetch(handler: FetchHandler) {
  const fetchMock = vi.fn(handler)
  vi.stubGlobal('$fetch', fetchMock)
  return fetchMock
}

/** Load the general page through the REAL list action (transport mocked) so state is non-trivial. */
async function seedGeneralState() {
  const listFetch = stubFetch(() => Promise.resolve({ data: GOLDEN_ALARM_GROUPS, row_count: 120, parameters: {} }))
  const store = useAlarmsStore()
  await store.fetchGroups({ limit: 50 }, { start: '2026-12-01T00:00:00Z', stop: '2026-12-02T00:00:00Z' })
  store.selectedGroupId = GOLDEN_ALARM_GROUPS[0]!.id
  store.affectedFeaturesByGroup[GOLDEN_ALARM_GROUPS[0]!.id] = {
    features: ['packet_count'],
    state: 'BoundViolation',
    bySeries: {},
  }
  expect(store.groups.length).toBeGreaterThan(0)
  expect(listFetch).toHaveBeenCalledTimes(1)
  return store
}

/** Everything observable about the store that a single-group read must leave untouched. */
function snapshot(store: ReturnType<typeof useAlarmsStore>) {
  return {
    state: JSON.parse(JSON.stringify(store.$state)) as Record<string, unknown>,
    stateKeys: Object.keys(store.$state).sort(),
    groups: store.groups,
    groupsRef: store.groups.slice(),
    groupIds: store.groups.map((group) => group.id),
    totalRowCount: store.totalRowCount,
    hasMore: store.hasMore,
    groupsQueryWindow: store.groupsQueryWindow,
    groupsQueryRevision: store.groupsQueryRevision,
    filter: JSON.parse(JSON.stringify(store.filter)),
    selectedGroupId: store.selectedGroupId,
    selectedGroup: store.selectedGroup,
    affectedCaches: JSON.parse(JSON.stringify(store.affectedFeaturesByGroup)),
    affectedCacheKeys: Object.keys(store.affectedFeaturesByGroup),
    index: store.alarmSeriesGroupIndex,
    indexBuildCount: store.alarmSeriesGroupIndexBuildCount,
    indexRevision: store.alarmSeriesGroupIndexRevision,
    verifications: store.alarmSeriesCandidateVerifications,
    isLoading: store.isLoading,
    isInitialLoad: store.isInitialLoad,
    isLoadingMore: store.isLoadingMore,
    error: store.error,
    patchingIds: [...store.patchingIds],
  }
}

describe('alarmsStore.fetchGroupById', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
  })

  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('issues exactly one GET to the encoded exact-ID route and returns the direct item', async () => {
    const store = useAlarmsStore()
    const group = explicitGroup()
    const fetchMock = stubFetch(() => Promise.resolve(group))

    const result = await store.fetchGroupById(EXPLICIT_ID)

    expect(result).toBe(group)
    expect(fetchMock).toHaveBeenCalledTimes(1)
    // exactly the URL: no query params, no method/body (default GET), no list envelope
    expect(fetchMock.mock.calls[0]).toEqual([`/api/v1/anomalies/groups/${EXPLICIT_ID}`])
    expect(result).not.toHaveProperty('data')
    expect(result).not.toHaveProperty('row_count')
  })

  it.each([
    ['slash', 'a/b'],
    ['percent', '100%25'],
    ['space and quotes', `has space 'single' "double"`],
    ['query characters', 'x?y=1&z#frag'],
    ['injection text', "x'; DROP TABLE alarm_groups; --"],
    ['unicode', 'é-☃'],
  ])('percent-encodes odd IDs exactly once (%s)', async (_name, id) => {
    const store = useAlarmsStore()
    const fetchMock = stubFetch(() => Promise.resolve(explicitGroup(id)))

    const result = await store.fetchGroupById(id)

    expect(result.id).toBe(id)
    expect(fetchMock.mock.calls).toEqual([[`/api/v1/anomalies/groups/${encodeURIComponent(id)}`]])
    const requested = String(fetchMock.mock.calls[0]![0]).slice('/api/v1/anomalies/groups/'.length)
    // encodeURIComponent preserves apostrophes; they are not URL path separators.
    expect(requested).not.toMatch(/[/?#\s"]/)
    expect(requested.includes("'")).toBe(id.includes("'"))
    expect(decodeURIComponent(requested)).toBe(id)
  })

  it('returns the producer item untouched, including index-parallel protocols with nulls', async () => {
    const store = useAlarmsStore()
    const group = explicitGroup()
    stubFetch(() => Promise.resolve(group))

    const result = await store.fetchGroupById(EXPLICIT_ID)

    expect(result.protocols).toEqual([null, 'Ethernet:ARP'])
    expect(result.series_ids).toHaveLength(result.protocols!.length)
    expect(result).toEqual(explicitGroup())
  })

  it('leaves every general Alarms state key and the index untouched on success', async () => {
    const store = await seedGeneralState()
    const before = snapshot(store)
    const fetchMock = stubFetch(() => Promise.resolve(explicitGroup()))

    const result = await store.fetchGroupById(EXPLICIT_ID)
    const after = snapshot(store)

    expect(result.id).toBe(EXPLICIT_ID)
    expect(fetchMock).toHaveBeenCalledTimes(1)
    expect(after.state).toEqual(before.state)
    expect(after.stateKeys).toEqual(before.stateKeys)
    expect(after.groupIds).toEqual(before.groupIds)
    expect(after.groupIds).not.toContain(EXPLICIT_ID)
    expect(after.groupsRef.every((group, ordinal) => group === before.groupsRef[ordinal])).toBe(true)
    expect(after.totalRowCount).toBe(120)
    expect(after.totalRowCount).toBe(before.totalRowCount)
    expect(after.hasMore).toBe(before.hasMore)
    expect(after.groupsQueryWindow).toBe(before.groupsQueryWindow)
    expect(after.groupsQueryRevision).toBe(before.groupsQueryRevision)
    expect(after.filter).toEqual(before.filter)
    expect(after.selectedGroupId).toBe(before.selectedGroupId)
    expect(after.affectedCaches).toEqual(before.affectedCaches)
    expect(after.affectedCacheKeys).toEqual(before.affectedCacheKeys)
    expect(after.affectedCacheKeys).not.toContain(EXPLICIT_ID)
    // the cached index is the identical object and nothing was rebuilt or re-verified
    expect(after.index).toBe(before.index)
    expect(after.indexBuildCount).toBe(before.indexBuildCount)
    expect(after.indexRevision).toBe(before.indexRevision)
    expect(after.verifications).toBe(before.verifications)
    expect(after.isLoading).toBe(before.isLoading)
    expect(after.isInitialLoad).toBe(before.isInitialLoad)
    expect(after.isLoadingMore).toBe(before.isLoadingMore)
    expect(after.error).toBe(before.error)
    expect(after.patchingIds).toEqual(before.patchingIds)
  })

  it('makes no list, append or affected-feature request on success', async () => {
    const store = await seedGeneralState()
    const fetchMock = stubFetch(() => Promise.resolve(explicitGroup()))

    await store.fetchGroupById(EXPLICIT_ID)

    const urls = fetchMock.mock.calls.map(([url]) => String(url))
    expect(urls).toEqual([`/api/v1/anomalies/groups/${EXPLICIT_ID}`])
    expect(urls.some((url) => url.endsWith('/anomalies/groups'))).toBe(false)
    expect(urls.some((url) => url.includes('/anomalies/series') || url.includes('/operations/bounds'))).toBe(false)
    expect(fetchMock.mock.calls.every(([, options]) => options === undefined)).toBe(true)
  })

  it.each([
    ['404', httpError(404, 'Not Found')],
    ['500', httpError(500, 'Failed to query anomaly group')],
    ['503 unavailable', httpError(503, 'unavailable')],
    ['network failure', new TypeError('fetch failed')],
  ])('propagates the %s failure without touching general state or the shared error', async (_name, failure) => {
    const store = await seedGeneralState()
    const before = snapshot(store)
    const fetchMock = stubFetch(() => Promise.reject(failure))

    await expect(store.fetchGroupById(EXPLICIT_ID)).rejects.toBe(failure)
    const after = snapshot(store)

    expect(fetchMock).toHaveBeenCalledTimes(1)
    expect(after.state).toEqual(before.state)
    expect(after.error).toBeNull()
    expect(after.error).toBe(before.error)
    expect(after.groupIds).toEqual(before.groupIds)
    expect(after.totalRowCount).toBe(before.totalRowCount)
    expect(after.hasMore).toBe(before.hasMore)
    expect(after.groupsQueryWindow).toBe(before.groupsQueryWindow)
    expect(after.groupsQueryRevision).toBe(before.groupsQueryRevision)
    expect(after.filter).toEqual(before.filter)
    expect(after.selectedGroupId).toBe(before.selectedGroupId)
    expect(after.affectedCaches).toEqual(before.affectedCaches)
    expect(after.index).toBe(before.index)
    expect(after.indexBuildCount).toBe(before.indexBuildCount)
    expect(after.verifications).toBe(before.verifications)
    expect(after.isLoading).toBe(before.isLoading)
    expect(after.isLoadingMore).toBe(before.isLoadingMore)
  })

  it('keeps the 404 status visible to the caller so a missing group can fail closed', async () => {
    const store = useAlarmsStore()
    stubFetch(() => Promise.reject(httpError(404, 'Not Found')))

    const failure = await store.fetchGroupById('absent').catch((error: unknown) => error)

    expect(failure).toMatchObject({ statusCode: 404, status: 404 })
  })

  it('does not coalesce, cache or reuse results between calls', async () => {
    const store = await seedGeneralState()
    const before = snapshot(store)
    let served = 0
    const fetchMock = stubFetch(() => Promise.resolve(explicitGroup(`00000000-0000-0000-0000-00000000000${++served}`)))

    const first = await store.fetchGroupById('one')
    const second = await store.fetchGroupById('one')

    expect(fetchMock).toHaveBeenCalledTimes(2)
    expect(first).not.toBe(second)
    expect(snapshot(store).state).toEqual(before.state)
    expect(snapshot(store).index).toBe(before.index)
  })

  it('does not change the shared loading flags while a read is pending', async () => {
    const store = await seedGeneralState()
    let release: (group: AnomalyGroupItem) => void = () => undefined
    stubFetch(() => new Promise((resolve) => { release = resolve as (group: AnomalyGroupItem) => void }))
    const before = snapshot(store)

    const pending = store.fetchGroupById(EXPLICIT_ID)
    const during = snapshot(store)
    expect(during.state).toEqual(before.state)
    expect(store.isLoading).toBe(false)
    expect(store.isLoadingMore).toBe(false)

    release(explicitGroup())
    await expect(pending).resolves.toMatchObject({ id: EXPLICIT_ID })
    expect(snapshot(store).state).toEqual(before.state)
  })
})
