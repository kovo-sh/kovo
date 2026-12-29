/** Read-only queries for the steps of one finding: which exchanges are a control, and who opened a page after a request. */
import type { DatabaseSync } from 'node:sqlite'
import { and, eq, isNull, sql } from 'drizzle-orm'
import * as tables from '../schema.ts'
import type { StoreDb } from '../store-session.ts'

/** The exchanges a confirmed proof of the run used as its control. A proof that names none adds none. */
export function confirmedControlIds(client: DatabaseSync, runId: string): ReadonlySet<string> {
  const rows = client
    .prepare(
      `SELECT DISTINCT control.value AS id
       FROM kernel_input_snapshots AS s, json_each(s.snapshot_json, '$.claims.controls') AS control
       WHERE s.run_id = ? AND s.outcome = 'confirmed'`,
    )
    .all(runId)
  return new Set(rows.flatMap(({ id }) => (typeof id === 'string' ? [id] : [])))
}

/** The accounts (`null`: nobody signed in) that opened a page after exchange `afterId`, in the same copy of the app. */
export function accountsThatOpened(
  db: StoreDb,
  page: {
    readonly runId: string
    readonly afterId: string
    readonly forkId: string | null
    readonly origin: string
    readonly pathAndQuery: string
  },
): readonly (string | null)[] {
  const x = tables.brokerExchanges
  const after = sql`(SELECT rowid FROM ${x} WHERE id = ${page.afterId})`
  return db
    .selectDistinct({ account: x.personaHandle })
    .from(x)
    .where(
      and(
        eq(x.runId, page.runId),
        eq(x.origin, page.origin),
        eq(x.pathAndQuery, page.pathAndQuery),
        eq(x.method, 'GET'),
        page.forkId === null ? isNull(x.forkId) : eq(x.forkId, page.forkId),
        sql`${x.status} BETWEEN 200 AND 299`,
        sql`${x}.rowid > ${after}`,
      ),
    )
    .all()
    .map(({ account }) => account)
}
