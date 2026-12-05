import type { SelectorItem, SelectorSort } from '~/types/api'
import type { Connection } from '~/types/golden-data'
import type { MacSourceItem } from '~/stores/macSourcesStore'
import type { ProtoSourceItem } from '~/stores/protoSourcesStore'

export function selectorConnection(item: SelectorItem): Connection {
  return {
    uci: item.series_id,
    source: item.source_label ?? item.source_ip ?? item.source_mac ?? '',
    destination: item.destination_label ?? item.destination_ip ?? item.destination_mac ?? '',
    sourceIp: item.source_ip,
    sourceMac: item.source_mac,
    destIp: item.destination_ip,
    destMac: item.destination_mac,
    protocol: item.protocol ?? '',
    port: item.port,
    state: item.state,
    isWildcard: item.is_wildcard,
    memberCount: item.member_count,
    collapsed_port_count: item.collapsed_port_count,
    ruleTrained: item.rule_trained,
    profiled: item.profiled,
    presence: item.presence,
  }
}

export function selectorMac(item: SelectorItem): MacSourceItem {
  return {
    mac: item.series_id,
    name: item.name,
    ip: item.ip,
    state: item.state,
    presence: item.presence,
  }
}

export function selectorProto(item: SelectorItem): ProtoSourceItem & { state: string; timeseriesId: string | null } {
  return {
    id: item.series_id,
    protocol: item.protocol,
    presence: item.presence,
    state: item.state,
    timeseriesId: item.timeseries_id,
  }
}

export function selectorSort(column: string | null | undefined, source: 'conn' | 'mac_traffic' | 'proto_traffic'): SelectorSort {
  const allowed: Record<typeof source, readonly string[]> = {
    conn: ['identity', 'state', 'source', 'destination', 'protocol', 'port'],
    mac_traffic: ['identity', 'state', 'name', 'ip'],
    proto_traffic: ['identity', 'state', 'protocol'],
  }
  const mapped = column === 'mac' || column === 'id' ? 'identity' : column
  return mapped && allowed[source].includes(mapped) ? mapped as SelectorSort : 'identity'
}

/**
 * Exact loaded alarm-group scope: the first 50 loaded groups plus the selected
 * group when it is genuinely loaded (later in the list or explicitly read).
 * Never invents an ID that is not backed by a loaded group.
 */
export function loadedSelectorAlarmScope(
  groups: readonly { id: string }[],
  selectedId: string | null,
  explicitGroups: readonly { id: string }[] = [],
): string[] {
  const ids = groups.slice(0, 50).map((group) => group.id)
  if (
    selectedId
    && !ids.includes(selectedId)
    && (groups.some((group) => group.id === selectedId) || explicitGroups.some((group) => group.id === selectedId))
  ) {
    ids.push(selectedId)
  }
  return ids
}

export interface SelectorAlarmScope {
  alarm_group_ids: string[]
  alarm_group_id: string | undefined
}

/**
 * Query scope for the selected alarm group.
 *
 * A selected group that is neither in the loaded list nor explicitly read
 * (pending, 404, read failure) FAILS CLOSED: the explicit empty scope `[]` is
 * sent together with the exact group ID, never the first rows or all groups.
 */
export function selectorAlarmScope(
  groups: readonly { id: string }[],
  selectedId: string | null,
  explicitGroup: { id: string } | null,
): SelectorAlarmScope {
  const resolved = selectedId === null
    || groups.some((group) => group.id === selectedId)
    || explicitGroup?.id === selectedId
  if (!resolved) return { alarm_group_ids: [], alarm_group_id: selectedId ?? undefined }
  return {
    alarm_group_ids: loadedSelectorAlarmScope(groups, selectedId, explicitGroup ? [explicitGroup] : []),
    alarm_group_id: selectedId ?? undefined,
  }
}

/** Loaded groups plus one explicitly read group; dedup by exact ID, original order kept. */
export function mergeScopeGroups<T extends { id: string }>(groups: readonly T[], explicitGroup: T | null): T[] {
  if (!explicitGroup || groups.some((group) => group.id === explicitGroup.id)) return [...groups]
  return [...groups, explicitGroup]
}

/** Visible message for a failed exact group read; 404 is reported as an absent group. */
export function explicitAlarmGroupError(id: string, error: unknown): string {
  const record = (error && typeof error === 'object' ? error : {}) as {
    status?: number
    statusCode?: number
    response?: { status?: number }
    message?: unknown
  }
  const status = record.statusCode ?? record.status ?? record.response?.status
  if (status === 404) return `Alarm group ${id} was not found`
  const message = error instanceof Error ? error.message : record.message ? String(record.message) : 'An unknown error occurred'
  return `Failed to load alarm group ${id}: ${message}`
}

/** Producer badge mapped to the heading prop shape (null state means no state). */
export function selectorBadge(
  badge: { features: string[]; state: 'NoBounds' | 'BoundViolation' | null } | null | undefined,
): { features: string[]; state: 'NoBounds' | 'BoundViolation' | undefined } {
  return { features: badge?.features ?? [], state: badge?.state ?? undefined }
}

/** Chat contribution ports are numeric; range/wildcard display ports are not and map to null. */
export function chatPort(port: string | null | undefined): number | null {
  if (port == null) return null
  const trimmed = port.trim()
  return /^\d+$/.test(trimmed) ? Number(trimmed) : null
}
