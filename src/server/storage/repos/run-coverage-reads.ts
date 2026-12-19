/**
 * C39-W0-E read-only storage queries behind the run `coverageSummary`: per-operation black-box exchange counts (the
 * Good-Turing sample) and the latest persisted `reports.body.coverageSummary` (`--resume-run` + portable export).
 */
import { desc, eq, sql } from 'drizzle-orm'
import {
  readRunCoverageSummary,
  type RunCoverageSummary,
} from '../../../shared/coverage-summary.ts'
import * as tables from '../schema.ts'
import type { StoreDb } from '../store-session.ts'

/** Recorded exchanges of one run grouped by `METHOD origin pathAndQuery` (secret-free: no headers or bodies). */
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
    .where(eq(x.runId, runId))
    .groupBy(x.method, x.origin, x.pathAndQuery)
    .all()
    .map(row => ({ ...row, count: Number(row.count) }))
}

/**
 * The run's latest report `coverageSummary`; `null` when the run has no report yet, or its latest report predates
 * C39 (legacy body without a summary) or carries a malformed one.
 */
export function latestRunCoverageSummary(db: StoreDb, runId: string): RunCoverageSummary | null {
  const row = db
    .select({ body: tables.reports.body })
    .from(tables.reports)
    .where(eq(tables.reports.runId, runId))
    .orderBy(desc(tables.reports.version))
    .limit(1)
    .get()
  return row ? readRunCoverageSummary(row.body) : null
}
