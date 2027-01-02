import { eq } from 'drizzle-orm'
import type { ReportBody } from '../../../domain.ts'
import {
  countGapsByKind,
  coverageGapKinds,
  withUnstoredEvents,
} from './coverage-gaps/coverage-gaps.ts'
import type { CoverageGapEntry, CoverageGapReport } from './coverage-gaps/coverage-gaps.ts'
import { brokerExchanges, coverageEntries, endpoints, events } from '../../storage/schema.ts'
import { projectRedactedPath } from '../../core/redact/redact-path-projection.ts'
import type { NamedSecret } from '../../redact.ts'
import type { Store } from '../../store.ts'

/**
 * Re-derive the live operational coverage-gap report as of a saved report version: keep only gaps whose
 * telemetry existed at or before the report's `createdAt` / `scopeRevision`, then recount by kind.
 */
export function filterCoverageGapsAsOfReport(
  storage: Store,
  runId: string,
  reportCreatedAt: number,
  body: ReportBody,
  liveReport: CoverageGapReport,
  /** The secrets `liveReport` was built with: its routes are spelled under them. */
  secrets: readonly NamedSecret[],
): CoverageGapReport {
  // Filter live telemetry strictly to records present at or before `report.createdAt` / `body.scopeRevision`.
  const validEventIds = new Set(
    storage.db
      .select({ id: events.id, createdAt: events.createdAt })
      .from(events)
      .where(eq(events.runId, runId))
      .all()
      .filter(ev => ev.createdAt <= reportCreatedAt)
      .map(ev => ev.id),
  )
  const validExchangeIds = new Set(
    storage.db
      .select({
        id: brokerExchanges.id,
        createdAt: brokerExchanges.createdAt,
        scopeRevision: brokerExchanges.scopeRevision,
      })
      .from(brokerExchanges)
      .where(eq(brokerExchanges.runId, runId))
      .all()
      .filter(ex => ex.createdAt <= reportCreatedAt && ex.scopeRevision <= body.scopeRevision)
      .map(ex => ex.id),
  )
  const validEndpointKeys = new Set(
    storage.db
      .select({
        origin: endpoints.origin,
        method: endpoints.method,
        pathTemplate: endpoints.pathTemplate,
        createdAt: endpoints.createdAt,
        scopeRevision: endpoints.scopeRevision,
      })
      .from(endpoints)
      .where(eq(endpoints.runId, runId))
      .all()
      .filter(ep => ep.createdAt <= reportCreatedAt && ep.scopeRevision <= body.scopeRevision)
      .map(
        ep =>
          `${ep.origin}\0${ep.method.toUpperCase()} ${projectRedactedPath(ep.pathTemplate, secrets)}`,
      ),
  )
  const validCoverageOrigins = new Set(
    storage.db
      .select({
        origin: coverageEntries.origin,
        updatedAt: coverageEntries.updatedAt,
        scopeRevision: coverageEntries.scopeRevision,
      })
      .from(coverageEntries)
      .where(eq(coverageEntries.runId, runId))
      .all()
      .filter(c => c.updatedAt <= reportCreatedAt && c.scopeRevision <= body.scopeRevision)
      .map(c => c.origin),
  )

  const filteredGaps: CoverageGapEntry[] = []
  for (const entry of liveReport.gaps) {
    if (entry.eventIds.length > 0 || entry.exchangeIds.length > 0) {
      const keptEvents = entry.eventIds.filter(id => validEventIds.has(id))
      const keptExchanges = entry.exchangeIds.filter(id => validExchangeIds.has(id))
      if (keptEvents.length === 0 && keptExchanges.length === 0) continue
      filteredGaps.push({
        ...entry,
        eventIds: keptEvents,
        exchangeIds: keptExchanges,
      })
      continue
    }
    if (entry.kind === 'uncovered_routes') {
      if (entry.route && !validEndpointKeys.has(`${entry.origin}\0${entry.route}`)) continue
      filteredGaps.push(entry)
      continue
    }
    if (
      !validCoverageOrigins.has(entry.origin) &&
      !body.findings.some(f => f.origin === entry.origin)
    ) {
      continue
    }
    filteredGaps.push(entry)
  }

  const countsByKind = countGapsByKind(filteredGaps)
  const activeParts = coverageGapKinds
    .filter(k => countsByKind[k] > 0)
    .map(k => `${countsByKind[k]} ${k}`)
  const snapshot: CoverageGapReport = {
    runId,
    generatedAt: new Date(reportCreatedAt).toISOString(),
    totalGaps: filteredGaps.length,
    countsByKind,
    gaps: filteredGaps,
    honestSummary:
      filteredGaps.length === 0
        ? 'No operational coverage gaps detected in recorded telemetry.'
        : `Detected ${filteredGaps.length} operational coverage gap(s): ${activeParts.join(', ')}.`,
  }
  return withUnstoredEvents(storage, snapshot)
}
