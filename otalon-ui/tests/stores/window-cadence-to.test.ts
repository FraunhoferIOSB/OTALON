import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'

import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { useRhythmReviewStore } from '~/stores/rhythmReviewStore'

const { getMock } = vi.hoisted(() => ({ getMock: vi.fn() }))

vi.mock('~/composables/useApi', () => ({
  useApi: () => ({ get: getMock }),
}))

function deferred<T>() {
  let resolve!: (value: T) => void
  const promise = new Promise<T>((res) => {
    resolve = res
  })
  return { promise, resolve }
}

describe('Cadence Review exclusive To reads', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    getMock.mockReset()
  })

  it('sends exact from/to bounds for fleet, refreshed profile, and timeline reads', async () => {
    const store = useRhythmReviewStore()
    getMock.mockResolvedValueOnce({ data: [] }).mockResolvedValueOnce({}).mockResolvedValueOnce({ data: [] })
    const since = '2026-11-30T23:00:00.000Z'
    const until = '2026-12-03T11:00:00.000Z'

    await store.loadFleet('conn', since, until)
    await store.refreshProfile('conn', 'series/uci', since, until)
    await store.loadEvents('conn', 'series/uci', since, until)

    expect(getMock.mock.calls).toEqual([
      ['/api/v1/frequency/profiles', { module: 'conn', since, until }],
      ['/api/v1/frequency/profile', { uci: 'series/uci', module: 'conn', since, until }],
      ['/api/v1/frequency/series%252Fuci/events', { module: 'conn', uci: 'series/uci', since, until }],
    ])
  })

  it('keeps All unbounded above while retaining the explicit epoch lower bound', async () => {
    const store = useRhythmReviewStore()
    getMock.mockResolvedValueOnce({ data: [] }).mockResolvedValueOnce({ data: [] })
    const allTimeSince = '1970-01-01T00:00:00.000Z'

    await store.loadFleet('conn', allTimeSince)
    await store.loadEvents('conn', 'series/uci', allTimeSince)

    expect(getMock.mock.calls).toEqual([
      ['/api/v1/frequency/profiles', { module: 'conn', since: allTimeSince }],
      ['/api/v1/frequency/series%252Fuci/events', { module: 'conn', uci: 'series/uci', since: allTimeSince }],
    ])
  })

  it('keeps the latest fleet response when an older window resolves later', async () => {
    const store = useRhythmReviewStore()
    const older = deferred<{ data: never[] }>()
    const newer = deferred<{ data: Array<{ series_id: string; module: string; has_profile: boolean }> }>()
    getMock.mockReturnValueOnce(older.promise).mockReturnValueOnce(newer.promise)

    const oldRequest = store.loadFleet('conn', 'old-from', 'old-to')
    const newRequest = store.loadFleet('conn', 'new-from', 'new-to')
    newer.resolve({ data: [{ series_id: 'new-window', module: 'conn', has_profile: true }] })
    await newRequest
    older.resolve({ data: [] })
    await oldRequest

    expect(store.profiles.map((profile) => profile.series_id)).toEqual(['new-window'])
    expect(getMock.mock.calls.map((call) => call[1])).toEqual([
      { module: 'conn', since: 'old-from', until: 'old-to' },
      { module: 'conn', since: 'new-from', until: 'new-to' },
    ])
  })

  it('accepts a selected-profile refresh across a same-window fleet reload', async () => {
    const store = useRhythmReviewStore()
    type Profile = { module: string; series_id: string; recent_absence_count: number }
    const initial = { module: 'conn', series_id: 'series', recent_absence_count: 0 }
    const refreshed = { ...initial, recent_absence_count: 2 }
    const profileResponse = deferred<Profile>()
    const fleetResponse = deferred<{ data: Profile[] }>()
    getMock
      .mockResolvedValueOnce({ data: [initial] })
      .mockReturnValueOnce(profileResponse.promise)
      .mockReturnValueOnce(fleetResponse.promise)

    await store.loadFleet('conn', 'from', 'to')
    const profileRequest = store.refreshProfile('conn', 'series', 'from', 'to')
    const fleetRequest = store.loadFleet('conn', 'from', 'to')
    fleetResponse.resolve({ data: [initial] })
    await fleetRequest
    profileResponse.resolve(refreshed)

    expect(await profileRequest).toBe(refreshed)
    expect(store.profiles).toEqual([refreshed])
  })

  it('does not let an earlier same-window fleet snapshot overwrite a successful profile refresh', async () => {
    const store = useRhythmReviewStore()
    type Profile = { module: string; series_id: string; recent_absence_count: number }
    const initial = { module: 'conn', series_id: 'series', recent_absence_count: 0 }
    const refreshed = { ...initial, recent_absence_count: 2 }
    const profileResponse = deferred<Profile>()
    const fleetResponse = deferred<{ data: Profile[] }>()
    getMock
      .mockResolvedValueOnce({ data: [initial] })
      .mockReturnValueOnce(fleetResponse.promise)
      .mockReturnValueOnce(profileResponse.promise)

    await store.loadFleet('conn', 'from', 'to')
    const fleetRequest = store.loadFleet('conn', 'from', 'to')
    const profileRequest = store.refreshProfile('conn', 'series', 'from', 'to')
    profileResponse.resolve(refreshed)
    expect(await profileRequest).toBe(refreshed)
    fleetResponse.resolve({ data: [initial] })
    await fleetRequest

    expect(store.profiles).toEqual([refreshed])
  })

  it('does not let a fleet snapshot overwrite a pending profile refresh that resolved before the fleet returned', async () => {
    const store = useRhythmReviewStore()
    type Profile = { module: string; series_id: string; recent_absence_count: number }
    const initial = { module: 'conn', series_id: 'series', recent_absence_count: 0 }
    const refreshed = { ...initial, recent_absence_count: 2 }
    const profileResponse = deferred<Profile>()
    const fleetResponse = deferred<{ data: Profile[] }>()
    getMock
      .mockResolvedValueOnce({ data: [initial] })
      .mockReturnValueOnce(profileResponse.promise)
      .mockReturnValueOnce(fleetResponse.promise)

    await store.loadFleet('conn', 'from', 'to')
    const profileRequest = store.refreshProfile('conn', 'series', 'from', 'to')
    const fleetRequest = store.loadFleet('conn', 'from', 'to')
    profileResponse.resolve(refreshed)
    expect(await profileRequest).toBe(refreshed)
    fleetResponse.resolve({ data: [initial] })
    await fleetRequest

    expect(store.profiles).toEqual([refreshed])
  })

  it('keeps incoming fleet values when no newer profile refresh completed after the fleet started', async () => {
    const store = useRhythmReviewStore()
    type Profile = { module: string; series_id: string; recent_absence_count: number }
    const initial = { module: 'conn', series_id: 'series', recent_absence_count: 0 }
    const refreshed = { ...initial, recent_absence_count: 2 }
    const incoming = { ...initial, recent_absence_count: 5 }
    const fleetResponse = deferred<{ data: Profile[] }>()
    getMock
      .mockResolvedValueOnce({ data: [initial] })
      .mockResolvedValueOnce(refreshed)
      .mockReturnValueOnce(fleetResponse.promise)

    await store.loadFleet('conn', 'from', 'to')
    expect(await store.refreshProfile('conn', 'series', 'from', 'to')).toBe(refreshed)
    const fleetRequest = store.loadFleet('conn', 'from', 'to')
    fleetResponse.resolve({ data: [incoming] })
    await fleetRequest

    expect(store.profiles).toEqual([incoming])
  })

  it('supersedes a selected-profile refresh when the fleet window changes', async () => {
    const store = useRhythmReviewStore()
    type Profile = { module: string; series_id: string; recent_absence_count: number }
    const initial = { module: 'conn', series_id: 'series', recent_absence_count: 0 }
    const staleProfile = deferred<Profile>()
    const newFleet = deferred<{ data: Profile[] }>()
    getMock
      .mockResolvedValueOnce({ data: [initial] })
      .mockReturnValueOnce(staleProfile.promise)
      .mockReturnValueOnce(newFleet.promise)

    await store.loadFleet('conn', 'old-from', 'old-to')
    const profileRequest = store.refreshProfile('conn', 'series', 'old-from', 'old-to')
    const fleetRequest = store.loadFleet('conn', 'new-from', 'new-to')
    staleProfile.resolve({ ...initial, recent_absence_count: 2 })
    expect(await profileRequest).toBeNull()
    const newWindowProfile = { ...initial, recent_absence_count: 1 }
    newFleet.resolve({ data: [newWindowProfile] })
    await fleetRequest

    expect(store.profiles).toEqual([newWindowProfile])
  })

  it('keeps the latest event timeline when an older window resolves later', async () => {
    const store = useRhythmReviewStore()
    const older = deferred<{ data: Array<{ start_ts: string }>; truncated: boolean }>()
    const newer = deferred<{ data: Array<{ start_ts: string }>; truncated: boolean }>()
    getMock.mockReturnValueOnce(older.promise).mockReturnValueOnce(newer.promise)

    const oldRequest = store.loadEvents('conn', 'series/uci', 'old-from', 'old-to')
    const newRequest = store.loadEvents('conn', 'series/uci', 'new-from', 'new-to')
    newer.resolve({ data: [{ start_ts: 'new-window' }], truncated: false })
    await newRequest
    older.resolve({ data: [{ start_ts: 'old-window' }], truncated: true })
    await oldRequest

    expect(store.events.map((event) => event.start_ts)).toEqual(['new-window'])
    expect(store.eventsTruncated).toBe(false)
  })

  it('keeps the latest selected-profile count response when an older window resolves later', async () => {
    const store = useRhythmReviewStore()
    const older = deferred<{ module: string; series_id: string }>()
    const newer = deferred<{ module: string; series_id: string }>()
    getMock.mockReturnValueOnce(older.promise).mockReturnValueOnce(newer.promise)

    const oldRequest = store.refreshProfile('conn', 'series', 'old-from', 'old-to')
    const newRequest = store.refreshProfile('conn', 'series', 'new-from', 'new-to')
    const newProfile = { module: 'conn', series_id: 'series' }
    newer.resolve(newProfile)
    expect(await newRequest).toBe(newProfile)
    older.resolve({ module: 'conn', series_id: 'series' })
    expect(await oldRequest).toBeNull()

    expect(getMock.mock.calls.map((call) => call[1])).toEqual([
      { uci: 'series', module: 'conn', since: 'old-from', until: 'old-to' },
      { uci: 'series', module: 'conn', since: 'new-from', until: 'new-to' },
    ])
  })

  it('derives all Cadence Review read callsites from the selected half-open window', () => {
    const source = readFileSync(resolve(process.cwd(), 'app/pages/operations/detection.vue'), 'utf8')

    expect(source).toContain('function rhythmReadBounds(): [since: string | undefined, until: string | undefined]')
    const nestedCall = (method: string) =>
      [...source.matchAll(new RegExp(`rhythm\\.${method}\\(((?:[^()]|\\([^()]*\\))*)\\)`, 'g'))].map(
        (match) => match[1]!.replace(/\s+/g, ' ').trim(),
      )
    const fleetCalls = nestedCall('loadFleet')
    const eventCalls = nestedCall('loadEvents')
    const profileCalls = nestedCall('refreshProfile')
    expect(fleetCalls.length).toBeGreaterThanOrEqual(4)
    expect(profileCalls).toHaveLength(1)
    expect(eventCalls).toHaveLength(2)
    expect([...fleetCalls, ...profileCalls, ...eventCalls].every((call) => /, \.\.\.rhythmReadBounds\(\),?$/.test(call))).toBe(true)
    expect(source).toContain('const { from, to } = rhythmWindow()\n  return [from, to]')
    expect(source).toContain("if (rhythmRange.value === 'All') return [RHYTHM_ALL_TIME_SINCE, undefined]")
    expect(source).not.toContain('rhythm.refreshProfile(current.module as RhythmModule, current.series_id)')
    expect(source).toContain('rhythmSelectedCountsCurrent.value = false')
    expect(source).toContain('if (refreshed && selectedRequest) {\n    selectedRhythm.value = refreshed\n    rhythmSelectedCountsCurrent.value = true')
    expect(source).toContain('if (alreadySelected) await refreshSelectedRhythmProfile()')
    expect(source).toContain('void refreshSelectedRhythmProfile()\n  void rhythm.loadHistory')
    expect(source).toContain('await refreshSelectedRhythmProfile()\n}, 5000)')
  })
})
