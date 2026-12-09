import { describe, expect, it } from 'vitest'

import type { DeviceItem, InventoryTrafficPresenceResponse } from '~/types/api'
import { buildInventoryTrafficPresence, inventoryMacs } from '~/utils/inventory-presence'

const WINDOW = {
  start: '2026-11-30T23:00:00Z',
  stop: '2026-12-03T11:00:00Z',
}

function device(id: number, macs: Array<string | null>): DeviceItem {
  return {
    id,
    interfaces: macs.map((mac, index) => ({
      id: index + 1,
      mac_address: mac,
      ipv4_address: null,
      ipv6_address: null,
      subnet: null,
      open_ports_summary: null,
      last_scan_at: null,
      notes: null,
      source: null,
    })),
  } as DeviceItem
}

function response(checked_macs: string[], present_macs: string[], window = WINDOW): InventoryTrafficPresenceResponse {
  return { ...window, checked_macs, present_macs }
}

describe('inventory packet presence', () => {
  it('does not use a recent or old last-scan timestamp as packet evidence', () => {
    const asset = { ...device(1, ['00:01:05:2b:ae:a2']), last_scan_at: '2026-12-02T10:00:00Z' }
    expect(buildInventoryTrafficPresence([asset], null, WINDOW).get(1)).toBe('unknown')
  })

  it('recognizes historical packets after case and separator normalization', () => {
    const assets = [device(1, ['00:01:05:2B:AE:A2']), device(2, ['00:01:05:93:50:9b'])]
    expect(inventoryMacs(assets)).toEqual(['00:01:05:2b:ae:a2', '00:01:05:93:50:9b'])
    const states = buildInventoryTrafficPresence(
      assets,
      response(['0001052baea2', '00010593509b'], ['00:01:05:2B:AE:A2']),
      WINDOW,
    )
    expect(states.get(1)).toBe('present')
    expect(states.get(2)).toBe('absent')
  })

  it('marks absence only when every valid interface MAC has successful coverage', () => {
    const assets = [device(1, ['00:01:05:2b:ae:a2']), device(2, ['00:01:05:2b:ae:a2', null])]
    const states = buildInventoryTrafficPresence(assets, response(['0001052baea2'], []), WINDOW)
    expect(states.get(1)).toBe('absent')
    expect(states.get(2)).toBe('unknown')
    expect(buildInventoryTrafficPresence([device(3, [null])], response([], []), WINDOW).get(3)).toBe('unknown')
    expect(buildInventoryTrafficPresence([device(4, [])], response([], []), WINDOW).get(4)).toBe('unknown')
  })

  it('requires exact window identity and cannot retain prior-window absence after failed refresh', () => {
    const asset = device(1, ['00:01:05:2b:ae:a2'])
    expect(
      buildInventoryTrafficPresence(
        [asset],
        response(['0001052baea2'], []),
        { start: WINDOW.start, stop: '2026-12-04T00:00:00Z' },
      ).get(1),
    ).toBe('unknown')
    expect(buildInventoryTrafficPresence([asset], null, WINDOW).get(1)).toBe('unknown')
  })

  it('uses any observed valid interface as present despite partial coverage', () => {
    const asset = device(1, ['00:01:05:2b:ae:a2', null])
    expect(buildInventoryTrafficPresence([asset], response(['0001052baea2'], ['0001052baea2']), WINDOW).get(1)).toBe(
      'present',
    )
  })
})
