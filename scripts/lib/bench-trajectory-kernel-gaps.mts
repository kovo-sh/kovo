import type { DatabaseSync } from 'node:sqlite'

type StatusBucket = '1xx' | '2xx' | '3xx' | '4xx' | '5xx' | 'unknown'
export type StoredLeadRejections = Readonly<Partial<Record<StatusBucket, number>>>

/**
 * Count stored kernel-rejected leads across the retained database, including dismissed and superseded rows.
 * The run-session lead writer puts the probe first in exchange_ids_json. Join only that exchange, within its
 * run, and group in SQLite so the result contains only HTTP classes and counts.
 * Null means the rejection schema is unavailable. A lead with missing status contributes to `unknown`.
 */
export function readStoredLeadRejections(db: DatabaseSync): StoredLeadRejections | null {
  const columns = (table: string) =>
    new Set(
      db
        .prepare('SELECT name FROM pragma_table_info(?)')
        .all(table)
        .map(row => row.name),
    )
  const leads = columns('verification_leads')
  if (!leads.has('reject_code')) return null

  const exchanges = columns('broker_exchanges')
  const canJoin =
    leads.has('run_id') &&
    leads.has('exchange_ids_json') &&
    ['id', 'run_id', 'status'].every(column => exchanges.has(column))
  const statusBucket = canJoin
    ? `CASE WHEN typeof(x.status) = 'integer' AND x.status BETWEEN 100 AND 599
        THEN CAST(x.status / 100 AS TEXT) || 'xx' ELSE 'unknown' END`
    : "'unknown'"
  const join = canJoin
    ? `LEFT JOIN broker_exchanges x ON x.run_id = l.run_id AND x.id =
        CASE WHEN json_valid(l.exchange_ids_json) THEN json_extract(l.exchange_ids_json, '$[0]') END`
    : ''
  const rows = db
    .prepare(`
    SELECT ${statusBucket} AS statusBucket, COUNT(*) AS count
    FROM verification_leads l ${join}
    WHERE l.reject_code IS NOT NULL
    GROUP BY 1 ORDER BY 1
  `)
    .all() as { statusBucket: StatusBucket; count: number }[]
  return Object.fromEntries(rows.map(({ statusBucket, count }) => [statusBucket, count]))
}
