/**
 * C39-W0-E read-only storage queries behind the run `coverageSummary`: per-operation black-box exchange counts (the
 * Good-Turing sample) and the latest persisted `reports.body.coverageSummary` (`--resume-run` + portable export).
 * Also owns `scanExchangesOf`, the one predicate every run-fact reader selects a run's exchanges with.
 */
import { and, asc, desc, eq, inArray, sql, type SQL } from 'drizzle-orm'
import {
  readRunCoverageSummary,
  type CoverageSummaryRead,
} from '../../../shared/coverage-summary.ts'
import * as tables from '../schema.ts'
import type { StoreDb } from '../store-session.ts'

/** The run event a retired live reviewer sealed its requests under; stores written before its removal still hold it. */
const POST_RUN_SEALED_EVENT = 'policy.tier2_judged.post_run_sealed'

/** The exchanges a retired live reviewer sent after a scan of this run ended (`POST_RUN_SEALED_EVENT`). */
function postRunExchangeIds(db: StoreDb, runId: string): readonly string[] {
  return db
    .select({ detail: tables.events.detail })
    .from(tables.events)
    .where(and(eq(tables.events.runId, runId), eq(tables.events.kind, POST_RUN_SEALED_EVENT)))
    .all()
    .flatMap(({ detail }): unknown[] =>
      Array.isArray(detail.exchangeIds) ? detail.exchangeIds : [],
    )
    .filter(id => typeof id === 'string')
}

/**
 * Selects the `broker_exchanges` rows the scan of `runId` itself sent: every row of the run but its post-run ones and the
 * identity reads the host sent for its own use (`exchange_kind`).
 */
export function scanExchangesOf(db: StoreDb, runId: string): SQL {
  const x = tables.brokerExchanges
  // One JSON parameter, so no id count can reach SQLite's bound-variable limit.
  const postRun = JSON.stringify(postRunExchangeIds(db, runId))
  const own = sql`${x.runId} = ${runId} AND ${x.exchangeKind} IS NULL`
  return sql`(${own} AND ${x.id} NOT IN (SELECT value FROM json_each(${postRun})))`
}

/** The run's events of `kinds`, oldest first. */
export function runEventsOfKinds(
  db: StoreDb,
  runId: string,
  kinds: readonly string[],
): { readonly kind: string; readonly detail: Record<string, unknown> }[] {
  const e = tables.events
  return db
    .select({ kind: e.kind, detail: e.detail })
    .from(e)
    .where(and(eq(e.runId, runId), inArray(e.kind, [...kinds])))
    .orderBy(asc(e.id))
    .all()
}

/** Scan exchanges of one run grouped by `METHOD origin pathAndQuery` (secret-free: no headers or bodies). */
export interface ObservedExchangeGroup {
  readonly method: string
  readonly origin: string
  readonly pathAndQuery: string
  readonly count: number
}

export function observedRunExchangeGroups(db: StoreDb, runId: string): ObservedExchangeGroup[] {
  const x = tables.brokerExchanges
  return db
    .select({
      method: x.method,
      origin: x.origin,
      pathAndQuery: x.pathAndQuery,
      count: sql<number>`COUNT(*)`,
    })
    .from(x)
    .where(scanExchangesOf(db, runId))
    .groupBy(x.method, x.origin, x.pathAndQuery)
    .all()
    .map(row => ({ ...row, count: Number(row.count) }))
}

/**
 * The run's latest report `coverageSummary`: `absent` when the run has no report yet or its latest report predates C39
 * (legacy body without a summary), `invalid` when the persisted one is malformed or breaks an integrity invariant.
 */
export function latestRunCoverageSummary(db: StoreDb, runId: string): CoverageSummaryRead {
  const row = db
    .select({ body: tables.reports.body })
    .from(tables.reports)
    .where(eq(tables.reports.runId, runId))
    .orderBy(desc(tables.reports.version))
    .limit(1)
    .get()
  return row ? readRunCoverageSummary(row.body) : { kind: 'absent' }
}
