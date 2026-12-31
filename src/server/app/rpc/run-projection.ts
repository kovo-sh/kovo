/**
 * Bounded run-detail projection + cursor-paged event history for the run workspace (`runData`,
 * `readRunEventsPage`, `runShellData` in `src/actions.ts`).
 */
import { and, desc, eq, inArray, lt, sql } from 'drizzle-orm'
import { isLocalLabEnvEnabled } from '../../../domain.ts'
import {
  isCurrentGoalRevisionFinding,
  MERGED_DUPLICATE_PLACEMENT,
  projectRunFindings,
  runFindingsScopeContext,
} from '../../../findings-view.ts'
import type {
  CanonicalSeverity,
  FindingDisposition,
  FindingPlacementExclusion,
  FindingsViewInputRow,
  RunScopeInput,
} from '../../../findings-view.ts'
import {
  autoAdmitAnchorForOrigin,
  matchesAutoAdmitAnchor,
  rankScopeAssets,
} from '../../discovery/surface/subdomain-discovery.ts'
import { modelReady } from '../../runtime/llm/model-settings.ts'
import * as tables from '../../storage/schema.ts'
import { toClientProject } from '../../storage/store-projects-core.ts'
import type { Store } from '../../store.ts'
import type { ActionContext } from '../action-context.ts'
import { serializeLabTarget } from './lab.ts'
import { liveVerifiedCountsByRun } from '../../storage/repos/reviewed-leads.ts'
import { countReviewedLeads } from './leads.ts'
import { findingTextOf } from './run-finding-text.ts'
import { runLabCopies } from './run-lab-copies.ts'
import { readRunProgress } from './run-progress.ts'
import { computeServerScopeRanking, personaScopeOrigins } from './scope-ranking.ts'
import type { ScopeRankingDeps } from './scope-ranking.ts'

/** True when a `discovery.subdomains_started` event has no subsequent `discovery.subdomains_discovered`. */
export function isSubdomainDiscoveryPendingFromEvents(
  events: readonly { id: number; kind: string }[],
): boolean {
  let lastStartedId = -1
  let lastDiscoveredId = -1
  for (const ev of events) {
    if (ev.kind === 'discovery.subdomains_started' && ev.id > lastStartedId) lastStartedId = ev.id
    if (ev.kind === 'discovery.subdomains_discovered' && ev.id > lastDiscoveredId) lastDiscoveredId = ev.id
  }
  return lastStartedId > lastDiscoveredId
}

/** Default inline projection caps for `runData` so huge runs never blow browser RAM on SSE refresh ticks. */
export const RUN_DETAIL_PROJECTION_CAPS = {
  evidence: 500,
  facts: 500,
  exchanges: 500,
  endpoints: 500,
  messages: 500,
  boardMessages: 500,
  events: 2000,
} as const

export type SerializableJsonValue =
  | string
  | number
  | boolean
  | null
  | SerializableJsonValue[]
  | { [key: string]: SerializableJsonValue }

export interface SerializableRunEvent {
  id: number
  runId: string | null
  kind: string
  message: string
  detail: Record<string, SerializableJsonValue>
  createdAt: number
}

/**
 * Server-authoritative `projectRunFindings` placement of one persisted finding row, attached to every
 * `runData` finding so headless clients (`kovo runs`, `kovo mcp`) never re-derive report/SARIF buckets.
 * `merged_duplicate` marks a row folded into another row by chain dedupe or baseline-header collapse;
 * `projectRunFindings` skips such rows so the UI's re-projection of `runData` stays idempotent.
 * `superseded` also marks a row recorded under an earlier goal revision: the revised goal replaced it.
 */
export interface RunFindingProjection {
  disposition: FindingDisposition
  effectiveSeverity: CanonicalSeverity
  excludedReason: FindingPlacementExclusion | null
}

/**
 * Attach the run-scoped `projectRunFindings` placement (same scope context as the UI headline + SARIF).
 * Only rows of the run's current goal revision are merged and listed, so an earlier-goal row can never absorb one.
 */
export function attachFindingProjections<T extends FindingsViewInputRow & { goalRevision: number }>(
  findings: readonly T[],
  run: RunScopeInput & { goalRevision: number },
  facts: Parameters<typeof runFindingsScopeContext>[1],
): Array<T & { projection: RunFindingProjection }> {
  const scope = runFindingsScopeContext(run, facts)
  // Surviving rows ship the projected (chain-merged / header-collapsed) row the projection describes, so
  // status, replaySpecId and evidence always agree with the disposition and with the UI's view.
  const placed = new Map<string, T & { projection: RunFindingProjection }>()
  const current = findings.filter(f => isCurrentGoalRevisionFinding(f, run.goalRevision))
  for (const item of projectRunFindings(current, scope).items) {
    placed.set(item.finding.id, {
      ...item.finding,
      projection: {
        disposition: item.disposition,
        effectiveSeverity: item.effectiveSeverity,
        excludedReason: item.excludedReason ?? null,
      },
    })
  }
  return findings.map(f => {
    const own = placed.get(f.id)
    if (own) return own
    // Earlier goal, or folded into a surviving row: keep the row's own placement, never list it on its own.
    const unlisted = isCurrentGoalRevisionFinding(f, run.goalRevision) ? MERGED_DUPLICATE_PLACEMENT : 'superseded'
    const solo = projectRunFindings([f], scope).items[0]!
    return {
      ...f,
      projection: {
        disposition: solo.disposition,
        effectiveSeverity: solo.effectiveSeverity,
        excludedReason: solo.excludedReason ?? unlisted,
      },
    }
  })
}

export interface RunProjectionQueryDeps extends ScopeRankingDeps {
  tables: typeof tables
  and: typeof and
  desc: typeof desc
  eq: typeof eq
  inArray: typeof inArray
  lt: typeof lt
  sql: typeof sql
}

/**
 * Build a strictly bounded run-detail projection with exact `totals` and cursor metadata,
 * avoiding full `projectDetail` aggregation and unbounded table dumps on every SSE refresh tick.
 */
export function buildBoundedRunProjection(
  db: Store,
  runId: string,
  deps: RunProjectionQueryDeps,
  options?: { limits?: Partial<Record<keyof typeof RUN_DETAIL_PROJECTION_CAPS, number>> },
) {
  const clampCap = (val: number | undefined, fallback: number) =>
    Math.max(1, Math.min(Math.floor(val ?? fallback), 5000))
  const caps = {
    evidence: clampCap(options?.limits?.evidence, RUN_DETAIL_PROJECTION_CAPS.evidence),
    facts: clampCap(options?.limits?.facts, RUN_DETAIL_PROJECTION_CAPS.facts),
    exchanges: clampCap(options?.limits?.exchanges, RUN_DETAIL_PROJECTION_CAPS.exchanges),
    endpoints: clampCap(options?.limits?.endpoints, RUN_DETAIL_PROJECTION_CAPS.endpoints),
    messages: clampCap(options?.limits?.messages, RUN_DETAIL_PROJECTION_CAPS.messages),
    boardMessages: clampCap(options?.limits?.boardMessages, RUN_DETAIL_PROJECTION_CAPS.boardMessages),
    events: clampCap(options?.limits?.events, RUN_DETAIL_PROJECTION_CAPS.events),
  }

  // Ascending append-only feeds (chat, board, facts, evidence) project their NEWEST `cap` rows, still in
  // ascending order, so post #cap+1 onward stays visible; older rows page in via an offset-paged `runDetail` read.
  db.flushNow()
  const newestWindow = (
    table: typeof deps.tables.messages | typeof deps.tables.boardMessages | typeof deps.tables.facts | typeof deps.tables.evidence,
    cap: number,
  ) => {
    const row = db.db.select({ count: deps.sql<number>`count(*)` }).from(table).where(deps.eq(table.runId, runId)).get()
    return { limit: cap, offset: Math.max(0, Number(row?.count ?? 0) - cap) }
  }
  const windows = {
    evidence: newestWindow(deps.tables.evidence, caps.evidence),
    facts: newestWindow(deps.tables.facts, caps.facts),
    messages: newestWindow(deps.tables.messages, caps.messages),
    boardMessages: newestWindow(deps.tables.boardMessages, caps.boardMessages),
  }
  const detail = db.runDetail(runId, {
    ...windows,
    exchanges: { limit: caps.exchanges },
    endpoints: { limit: caps.endpoints },
    includeTotals: true,
  })

  const subdomainDiscoveryPending = detail.run.phase === 'review'
    ? isSubdomainDiscoveryPendingFromEvents(
        db.db
          .select({ id: deps.tables.events.id, kind: deps.tables.events.kind })
          .from(deps.tables.events)
          .where(deps.and(
            deps.eq(deps.tables.events.runId, runId),
            deps.inArray(deps.tables.events.kind, ['discovery.subdomains_started', 'discovery.subdomains_discovered']),
          ))
          .orderBy(deps.desc(deps.tables.events.id))
          .limit(4)
          .all(),
      )
    : false

  // Query only project asset flags needed for subdomain inheritance — never aggregate full `projectDetail`.
  const includeSubdomainOrigins = db.db
    .select({
      origin: deps.tables.projectAssets.origin,
      includeSubdomains: deps.tables.projectAssets.includeSubdomains,
      thirdParty: deps.tables.projectAssets.thirdParty,
    })
    .from(deps.tables.projectAssets)
    .where(deps.eq(deps.tables.projectAssets.projectId, detail.run.projectId))
    .all()
    .filter(a => a.includeSubdomains && !a.thirdParty)
    .map(a => a.origin)

  const eventsCountRow = db.db
    .select({ count: deps.sql<number>`count(*)` })
    .from(deps.tables.events)
    .where(deps.eq(deps.tables.events.runId, runId))
    .get()
  const eventsTotal = Number(eventsCountRow?.count ?? 0)

  const totals = {
    evidence: detail.paging?.totals?.evidence ?? detail.evidence.length,
    facts: detail.paging?.totals?.facts ?? detail.facts.length,
    exchanges: detail.paging?.totals?.exchanges ?? detail.exchangesSummary.length,
    endpoints: detail.paging?.totals?.endpoints ?? detail.endpoints.length,
    endpointParams: detail.paging?.totals?.endpointParams ?? detail.endpointParams.length,
    messages: detail.paging?.totals?.messages ?? detail.messages.length,
    boardMessages: detail.paging?.totals?.boardMessages ?? detail.boardMessages.length,
    events: eventsTotal,
  }

  // Bound persona starting hosts are operator-named scope: pre-select them (when first-party).
  const scopePersonaOrigins = personaScopeOrigins(detail.personas, detail.run.approvedPersonaIds)
  const scopeRanking = computeServerScopeRanking(
    detail.run,
    { ...detail.project, personaOrigins: scopePersonaOrigins },
    includeSubdomainOrigins,
    deps,
  )

  // The one place that says the phase of a run: the dashboard and the CLI show what stands here.
  const { phase, progress } = readRunProgress(db, detail.run, detail.assignments)

  return {
    ...detail,
    run: { ...detail.run, phase },
    progress,
    project: toClientProject(detail.project),
    findings: attachFindingProjections(detail.findings, detail.run, detail),
    // Open Tier 2 Judged / Tier 3 Source-Evidenced rows (advisory; never part of any confirmed count).
    reviewedLeads: countReviewedLeads(db, runId),
    subdomainDiscoveryPending,
    includeSubdomainOrigins,
    scopePersonaOrigins,
    rankedAssets: scopeRanking.rankedAssets,
    recommendedScopeAssetIds: scopeRanking.recommendedScopeAssetIds,
    highSignalScopeAssetIds: scopeRanking.highSignalScopeAssetIds,
    projection: {
      bounded: true as const,
      caps,
      totals,
      truncated: {
        evidence: totals.evidence > detail.evidence.length,
        facts: totals.facts > detail.facts.length,
        exchanges: totals.exchanges > detail.exchangesSummary.length,
        endpoints: totals.endpoints > detail.endpoints.length,
        messages: totals.messages > detail.messages.length,
        boardMessages: totals.boardMessages > detail.boardMessages.length,
        events: totals.events > caps.events,
      },
      // Offsets where the next OLDER page continues: newest-first exchanges resume after the inline page; the
      // ascending newest-N feeds resume below their window start (an offset-paged `runDetail` read below the cursor).
      cursors: {
        eventsHead: detail.cursor,
        exchangesOffset: detail.exchangesSummary.length,
        messagesOffset: windows.messages.offset,
        factsOffset: windows.facts.offset,
        evidenceOffset: windows.evidence.offset,
        endpointsOffset: detail.endpoints.length,
        boardMessagesOffset: windows.boardMessages.offset,
      },
    },
  }
}

/** Cursor-paginated event history loader (older-than `beforeId`, newer-than `afterId`, or newest page). */
export function queryRunEventsPage(
  db: Store,
  runId: string,
  deps: Pick<RunProjectionQueryDeps, 'tables' | 'and' | 'desc' | 'eq' | 'lt' | 'sql'>,
  options: { beforeId?: number; afterId?: number; limit?: number } = {},
): {
  events: SerializableRunEvent[]
  hasMore: boolean
  oldestId: number | null
  newestId: number | null
  totalCount: number
} {
  db.run(runId)
  const limit = Math.max(1, Math.min(Math.floor(options.limit ?? 200), 1000))
  const totalRow = db.db
    .select({ count: deps.sql<number>`count(*)` })
    .from(deps.tables.events)
    .where(deps.eq(deps.tables.events.runId, runId))
    .get()
  const totalCount = Number(totalRow?.count ?? 0)

  if (options.afterId !== undefined) {
    const rows = db.eventsAfter(runId, options.afterId, limit + 1)
    const hasMore = rows.length > limit
    const events = (hasMore ? rows.slice(0, limit) : rows).map(ev => ({
      id: ev.id,
      runId,
      kind: ev.kind,
      message: ev.message,
      detail: ev.detail as Record<string, SerializableJsonValue>,
      createdAt: ev.createdAt,
    }))
    return {
      events,
      hasMore,
      oldestId: events.length ? events[0]!.id : null,
      newestId: events.length ? events[events.length - 1]!.id : null,
      totalCount,
    }
  }

  const rowsDesc = db.db
    .select()
    .from(deps.tables.events)
    .where(options.beforeId !== undefined
      ? deps.and(deps.eq(deps.tables.events.runId, runId), deps.lt(deps.tables.events.id, options.beforeId))
      : deps.eq(deps.tables.events.runId, runId))
    .orderBy(deps.desc(deps.tables.events.id))
    .limit(limit + 1)
    .all()
  const hasMore = rowsDesc.length > limit
  const pageDesc = hasMore ? rowsDesc.slice(0, limit) : rowsDesc
  const events: SerializableRunEvent[] = pageDesc.reverse().map(ev => ({
    id: ev.id,
    runId: ev.runId,
    kind: ev.kind,
    message: ev.message,
    detail: ev.detail as Record<string, SerializableJsonValue>,
    createdAt: ev.createdAt,
  }))
  return {
    events,
    hasMore,
    oldestId: events.length ? events[0]!.id : null,
    newestId: events.length ? events[events.length - 1]!.id : null,
    totalCount,
  }
}

function runData({ store, execution }: ActionContext, data: { runId: string }) {
  const db = store()
  const projected = buildBoundedRunProjection(db, data.runId, {
    rankScopeAssets,
    autoAdmitAnchorForOrigin,
    matchesAutoAdmitAnchor,
    tables,
    and,
    desc,
    eq,
    inArray,
    lt,
    sql,
  })
  const { findings, replaySpecs, retestRuns, exchangesSummary, reports } = projected
  return {
    ...projected,
    ...findingTextOf(db, projected.run, { findings, replaySpecs, retestRuns, exchangesSummary, reports }),
    labTarget: serializeLabTarget(execution().labRunner.getTarget(data.runId)),
    localLabEnvEnabled: isLocalLabEnvEnabled(),
    labCopies: runLabCopies(db, projected.run),
    hasModel: modelReady(db),
  }
}

function readRunEventsPage(
  { store }: ActionContext,
  data: { runId: string; beforeId?: number; afterId?: number; limit?: number },
) {
  return queryRunEventsPage(
    store(),
    data.runId,
    { tables, and, desc, eq, lt, sql },
    {
      beforeId: data.beforeId,
      afterId: data.afterId,
      limit: data.limit,
    },
  )
}

// Run workspace shell: the run switcher (every run in the workspace, newest first, with
// project names) and true totals for lists the run detail caps (exchanges, events).
function runShellData({ store }: ActionContext, data: { runId: string }) {
  const db = store()
  const summary = db.runShellSummary(data.runId)
  const liveVerified = liveVerifiedCountsByRun(db.db)
  // Beside `findings`, never in it: `kovo runs list` must not read a run with only Tier 2 findings as one without any.
  const runs = summary.runs.map(r => ({ ...r, liveVerified: liveVerified.get(r.id) ?? 0 }))
  return { ...summary, runs }
}

/** Handler table backing the server functions; each entry is `(ctx: ActionContext, data)` (or a subset). */
export const runProjectionRpc = Object.freeze({
  runData,
  readRunEventsPage,
  runShellData,
})
