import type { DeviceItem, InventoryTrafficPresenceResponse } from '~/types/api'

export type InventoryTrafficState = 'present' | 'absent' | 'unknown'

const normalizeMac = (value: unknown): string | null => {
  if (typeof value !== 'string') return null
  const candidate = value.trim()
  if (/^[0-9a-f]{12}$/i.test(candidate)) return candidate.toLowerCase()
  if (/^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$/i.test(candidate)) return candidate.replaceAll(':', '').toLowerCase()
  if (/^[0-9a-f]{2}(?:-[0-9a-f]{2}){5}$/i.test(candidate)) return candidate.replaceAll('-', '').toLowerCase()
  if (/^[0-9a-f]{4}(?:\.[0-9a-f]{4}){2}$/i.test(candidate)) return candidate.replaceAll('.', '').toLowerCase()
  return null
}

export function inventoryMacs(devices: DeviceItem[]): string[] {
  return [
    ...new Set(
      devices.flatMap((device) =>
        (device.interfaces ?? [])
          .map((iface) => normalizeMac(iface.mac_address))
          .filter((mac): mac is string => mac !== null)
          .map((mac) => mac.replace(/(..)(?=.)/g, '$1:')),
      ),
    ),
  ].sort()
}

export function buildInventoryTrafficPresence(
  devices: DeviceItem[],
  response: InventoryTrafficPresenceResponse | null,
  requestWindow: { start: string; stop: string } | null,
): Map<number, InventoryTrafficState> {
  const result = new Map<number, InventoryTrafficState>()
  const matchesWindow = Boolean(
    response &&
      requestWindow &&
      response.start === requestWindow.start &&
      response.stop === requestWindow.stop,
  )
  const checked = new Set(
    matchesWindow
      ? response!.checked_macs.map(normalizeMac).filter((mac): mac is string => mac !== null)
      : [],
  )
  const present = new Set(
    matchesWindow
      ? response!.present_macs.map(normalizeMac).filter((mac): mac is string => mac !== null)
      : [],
  )

  for (const device of devices) {
    const interfaces = device.interfaces ?? []
    const rawMacs = interfaces.map((iface) => iface.mac_address)
    const macs = rawMacs.map(normalizeMac)
    if (matchesWindow && macs.some((mac) => mac !== null && present.has(mac))) {
      result.set(device.id, 'present')
      continue
    }
    const known = macs.filter((mac): mac is string => mac !== null)
    const completeCoverage = interfaces.length > 0 && known.length === interfaces.length && known.every((mac) => checked.has(mac))
    result.set(device.id, matchesWindow && completeCoverage ? 'absent' : 'unknown')
  }
  return result
}
