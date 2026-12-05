import type { Connection } from '~/types/golden-data'
import { OrderedAlarmSeriesIndex } from '~/utils/alarm-series-index'
import { matchesPortCollapseAlarmFilter, parseUciToConnection } from '~/utils/uci'

export type SelectedAlarmGroupPredicate = (connection: Connection) => boolean

/** Preserve the slow helper's row ordering and enrichment using indexed absence checks. */
export function indexedAlarmFilteredConnections(
  selectable: Connection[],
  seriesIds: string[],
  isAnomalous: (uci: string) => boolean,
  matchesSelectedGroup?: SelectedAlarmGroupPredicate,
): Connection[] {
  const enrich = (connection: Connection): Connection =>
    isAnomalous(connection.uci) ? { ...connection, state: 'anomaly' } : connection

  if (seriesIds.length === 0) return selectable.map(enrich)

  const affectedUcis = new Set(seriesIds)
  const base = selectable.filter((connection) =>
    matchesSelectedGroup
      ? matchesSelectedGroup(connection)
      : matchesPortCollapseAlarmFilter(connection.uci, affectedUcis),
  )
  const accepted = new OrderedAlarmSeriesIndex(base.map((connection) => connection.uci))
  const absent: Connection[] = []

  for (const seriesId of seriesIds) {
    if (!seriesId.includes('/')) continue
    if (accepted.findFirstMatch(seriesId, 'indexed-left')) continue
    const connection = parseUciToConnection({ uci: seriesId }, 'silent')
    absent.push(connection)
    accepted.append(connection.uci)
  }

  return [...base, ...absent].map(enrich)
}
