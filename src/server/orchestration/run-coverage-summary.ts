/**
 * C39-W0-E: build the run's plain host `RunCoverageSummary` at session close (both turn sources, via
 * `closeRunSession`). Every number is read from attested host state — Phase-0 routes, the white-box route IR, the
 * run's recorded broker exchanges, and the durable frontier's obligation rows — never from a model claim or a score.
 */
import {
  RUN_COVERAGE_OUTCOME_CLASSES,
  ZERO_OUTCOMES,
  type RunCoverageOpenObligation,
  type RunCoverageOutcomeClass,
  type RunCoverageSummary,
} from '../../shared/coverage-summary.ts'
import { assertNever } from '../../shared/run-status.ts'
import { normalizeRouteTemplate } from '../core/url/route-template.ts'
import type { RouteGuardIRRecord } from '../discovery/route-ir/types.ts'
import {
  hydrateResumeRunFrontier,
  loadResumeRunOpenFrontier,
  type LiveRunGraph,
} from '../engine/live-bootstrap.ts'
import type { GridRoute } from '../engine/proxy-grid.ts'
import { redactExactValues, type NamedSecret } from '../redact.ts'
import { FrontierStore, type FrontierItem } from '../storage/repos/frontier-store.ts'
import {
  observedRunExchangeGroups,
  type ObservedExchangeGroup,
} from '../storage/repos/run-coverage-reads.ts'

/** The frontier lane of pullable obligations (`FrontierStore`'s default pull lane); other lanes are not obligations. */
const OBLIGATION_LANE = 'lead'
/** Feature a settling stage writes on a frontier row to attest its settlement tier (0 static, 1 runtime, 2 agentic). */
const SETTLED_TIER_FEATURE = 'settledTier'

/** Only terminal classes are settled; `transient_error` stays owed and `blocked_missing_prereq` waits (ledger rule). */
function isSettledClass(outcome: RunCoverageOutcomeClass): boolean {
  switch (outcome) {
    case 'confirmed':
    case 'enforced_control':
    case 'not_applicable':
      return true
    case 'blocked_missing_prereq':
    case 'transient_error':
    case 'open':
      return false
    default:
      return assertNever(outcome, 'run coverage outcome class')
  }
}
const OUTCOME_CLASSES: ReadonlySet<string> = new Set(RUN_COVERAGE_OUTCOME_CLASSES)

export interface RunCoverageSummaryInput {
  readonly routes: readonly Pick<GridRoute, 'origin' | 'method' | 'pathTemplate'>[]
  readonly moduleRoutes: readonly Pick<
    RouteGuardIRRecord,
    'method' | 'pathTemplate' | 'sourceFile'
  >[]
  readonly observed: readonly ObservedExchangeGroup[]
  readonly obligations: Iterable<FrontierItem>
  readonly stopReason: string
  readonly secrets: readonly NamedSecret[]
}

const opShape = (method: string, path: string): string =>
  `${method.toUpperCase()} ${normalizeRouteTemplate(path, { preserveCase: false })}`

/** Pure summary builder (the unit under test); `collectRunCoverageSummary` feeds it from the live session. */
export function buildRunCoverageSummary(input: RunCoverageSummaryInput): RunCoverageSummary {
  // Black-box Good-Turing sample: one species per (origin, method, route shape); n = exchanges, f1 = singletons.
  const species = new Map<string, number>()
  const observedShapes = new Set<string>()
  const observedPathShapes = new Set<string>()
  for (const g of input.observed) {
    const shape = opShape(g.method, g.pathAndQuery)
    const key = `${g.origin.toLowerCase()} ${shape}`
    species.set(key, (species.get(key) ?? 0) + g.count)
    observedShapes.add(key)
    observedPathShapes.add(opShape('', g.pathAndQuery))
  }
  let n = 0
  let f1 = 0
  for (const count of species.values()) {
    n += count
    if (count === 1) f1 += 1
  }
  const routeKeys = new Set(
    input.routes.map(r => `${r.origin.toLowerCase()} ${opShape(r.method, r.pathTemplate)}`),
  )
  const inspectedRoutes = [...routeKeys].filter(k => observedShapes.has(k)).length

  // White-box modules: a declaring file is inspected once any of its routes was exercised live (`ALL` = any method).
  const observedOps = new Set([...observedShapes].map(k => k.slice(k.indexOf(' ') + 1)))
  const moduleFiles = new Set<string>()
  const inspectedFiles = new Set<string>()
  for (const r of input.moduleRoutes) {
    moduleFiles.add(r.sourceFile)
    const hit =
      r.method.toUpperCase() === 'ALL'
        ? observedPathShapes.has(opShape('', r.pathTemplate))
        : observedOps.has(opShape(r.method, r.pathTemplate))
    if (hit) inspectedFiles.add(r.sourceFile)
  }

  const outcomes: Record<RunCoverageOutcomeClass, number> = { ...ZERO_OUTCOMES }
  const settledByTier = { tier0: 0, tier1: 0, tier2: 0, unattributed: 0 }
  const openFrontierSnapshot: RunCoverageOpenObligation[] = []
  for (const item of input.obligations) {
    if (item.lane !== OBLIGATION_LANE) continue
    const outcomeClass = OUTCOME_CLASSES.has(item.status)
      ? (item.status as RunCoverageOutcomeClass)
      : 'open'
    outcomes[outcomeClass] += 1
    if (!isSettledClass(outcomeClass)) {
      openFrontierSnapshot.push(snapshotObligation(item, input.secrets))
      continue
    }
    const tier = item.features[SETTLED_TIER_FEATURE]
    if (tier === 0) settledByTier.tier0 += 1
    else if (tier === 1) settledByTier.tier1 += 1
    else if (tier === 2) settledByTier.tier2 += 1
    else settledByTier.unattributed += 1
  }

  return {
    schemaVersion: 1,
    routes: { known: routeKeys.size, inspected: inspectedRoutes },
    modules: { known: moduleFiles.size, inspected: inspectedFiles.size },
    settledByTier,
    outcomes,
    stopReason: input.stopReason,
    gtC: n === 0 ? null : 1 - f1 / n,
    hasUninspectedModules: inspectedFiles.size < moduleFiles.size,
    ...(openFrontierSnapshot.length > 0 ? { openFrontierSnapshot } : {}),
  }
}

/** Open obligation row with its body secret-redacted; an un-round-trippable body is dropped to `null`. */
function snapshotObligation(
  item: FrontierItem,
  secrets: readonly NamedSecret[],
): RunCoverageOpenObligation {
  return {
    itemKey: item.itemKey,
    lane: item.lane,
    origin: item.origin,
    classSig: item.classSig,
    status: item.status,
    tieKey: item.tieKey,
    features: { ...item.features },
    payloadJson: redactedPayloadJson(item.payload, secrets),
    attempts: item.attempts,
  }
}

function redactedPayloadJson(payload: unknown, secrets: readonly NamedSecret[]): string | null {
  const redacted = redactExactValues(JSON.stringify(payload ?? null), secrets)
  try {
    JSON.parse(redacted)
    return redacted
  } catch {
    return null // fail closed: a redaction that broke the JSON never persists the raw body
  }
}

/** Read the session's attested inputs (routes, route IR, exchanges, durable frontier) and build its summary. */
export function collectRunCoverageSummary(session: {
  readonly graph: Pick<LiveRunGraph, 'storage' | 'frontierStore'>
  readonly run: { readonly id: string }
  readonly routes: RunCoverageSummaryInput['routes']
  readonly staticSurface: { readonly routeIr: RunCoverageSummaryInput['moduleRoutes'] }
  readonly metrics: { readonly terminationReason: string }
  readonly secrets: readonly NamedSecret[]
}): RunCoverageSummary {
  const { graph, run } = session
  const frontier = new FrontierStore(graph.frontierStore)
  try {
    return buildRunCoverageSummary({
      routes: session.routes,
      moduleRoutes: session.staticSurface.routeIr,
      observed: observedRunExchangeGroups(graph.storage.db, run.id),
      obligations: frontier.scan({ lane: OBLIGATION_LANE }),
      stopReason: session.metrics.terminationReason,
      secrets: session.secrets,
    })
  } finally {
    frontier.close()
  }
}

/**
 * Session-open `--resume-run` hydration: re-seed the run's durable frontier with the OPEN obligations its prior report
 * saved (a `budget_paused` run resuming, or an explicit prior run id). Legacy / summary-less reports are a clean no-op; a
 * corrupt summary hydrates nothing and records why.
 */
export function resumeRunFrontierOnOpen(
  graph: Pick<LiveRunGraph, 'storage' | 'frontierStore' | 'trace'>,
  runId: string,
  priorRunId: string = runId,
): { readonly hydrated: number; readonly alreadyPresent: number } | null {
  const prior = loadResumeRunOpenFrontier(graph.storage, priorRunId)
  if (prior.kind === 'absent') return null
  if (prior.kind === 'invalid') {
    graph.storage.event(
      runId,
      'seam.frontier.resume_refused',
      'The prior coverage summary failed its integrity check; no saved obligation was hydrated.',
      { priorRunId, violation: prior.violation },
    )
    return null
  }
  const { snapshot } = prior
  if (snapshot.length === 0) return null
  const frontier = new FrontierStore(graph.frontierStore)
  try {
    const result = hydrateResumeRunFrontier(frontier, snapshot)
    graph.trace.count('seam.frontier.resumed', result.hydrated)
    graph.storage.event(
      runId,
      'seam.frontier.resumed',
      'Resumed run hydrated its saved open obligations.',
      {
        priorRunId,
        hydrated: result.hydrated,
        alreadyPresent: result.alreadyPresent,
      },
    )
    return result
  } finally {
    frontier.close()
  }
}
