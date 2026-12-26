/**
 * C39-W0-E: build the run's plain host `RunCoverageSummary` at session close (both turn sources, via
 * `closeRunSession`). Every number is read from attested host state — Phase-0 routes, the white-box route IR, the
 * run's recorded broker exchanges, and the proof verdicts its surface checkpoint holds — never from a model claim or a
 * score.
 */
import {
  RUN_COVERAGE_OUTCOME_CLASSES,
  ZERO_OUTCOMES,
  type RunCoverageOutcomeClass,
  type RunCoverageSummary,
} from '../../shared/coverage-summary.ts'
import { assertNever } from '../../shared/run-status.ts'
import {
  surfaceOutcomeOf,
  type SurfaceOperationRecord,
} from '../core/coverage/surface-ledger-types.ts'
import { normalizeRouteTemplate } from '../core/url/route-template.ts'
import type { RouteGuardIRRecord } from '../discovery/route-ir/types.ts'
import {
  copySurfaceCheckpoint,
  readSurfaceCheckpoint,
} from '../engine/coding-swarm/seam-surface-checkpoint.ts'
import type { LiveRunGraph } from '../engine/live-bootstrap.ts'
import type { GridRoute } from '../engine/proxy-grid.ts'
import {
  observedRunExchangeGroups,
  type ObservedExchangeGroup,
} from '../storage/repos/run-coverage-reads.ts'

/** Only terminal classes are settled: a transient, blocked or open verdict decided nothing. */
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

/** The strongest verdict first: what an oracle finally said of one persona on one operation. */
const OUTCOME_PRECEDENCE: readonly RunCoverageOutcomeClass[] = RUN_COVERAGE_OUTCOME_CLASSES

/** One outcome per distinct `(operation, oracle, persona)` a round of this run judged (a prior run reports its own). */
function provedOutcomesOf(
  operations: readonly Pick<SurfaceOperationRecord, 'proofs'>[],
): RunCoverageOutcomeClass[] {
  return operations.flatMap(({ proofs }) => {
    const byClaim = new Map<string, RunCoverageOutcomeClass[]>()
    for (const { phase, oracle, persona, verdict } of proofs) {
      if (phase === 'prior_run') continue
      const claim = JSON.stringify([oracle, persona])
      byClaim.set(claim, [...(byClaim.get(claim) ?? []), surfaceOutcomeOf(verdict)])
    }
    return [...byClaim.values()].map(
      seen => OUTCOME_PRECEDENCE.find(o => seen.includes(o)) ?? 'open',
    )
  })
}

export interface RunCoverageSummaryInput {
  readonly routes: readonly Pick<GridRoute, 'origin' | 'method' | 'pathTemplate'>[]
  readonly moduleRoutes: readonly Pick<
    RouteGuardIRRecord,
    'method' | 'pathTemplate' | 'sourceFile'
  >[]
  readonly observed: readonly ObservedExchangeGroup[]
  /** The run's surface operations (`[]`: no swarm session closed). */
  readonly operations: readonly Pick<SurfaceOperationRecord, 'proofs'>[]
  readonly stopReason: string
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
  for (const outcome of provedOutcomesOf(input.operations)) outcomes[outcome] += 1
  // Every one was settled by an agent's kernel round: tier 2.
  const tier2 = RUN_COVERAGE_OUTCOME_CLASSES.filter(isSettledClass).reduce(
    (n, o) => n + outcomes[o],
    0,
  )

  return {
    schemaVersion: 1,
    routes: { known: routeKeys.size, inspected: inspectedRoutes },
    modules: { known: moduleFiles.size, inspected: inspectedFiles.size },
    settledByTier: { tier0: 0, tier1: 0, tier2, unattributed: 0 },
    outcomes,
    stopReason: input.stopReason,
    gtC: n === 0 ? null : 1 - f1 / n,
    hasUninspectedModules: inspectedFiles.size < moduleFiles.size,
  }
}

/** Read the session's attested inputs (routes, route IR, exchanges, surface checkpoint) and build its summary. */
export function collectRunCoverageSummary(session: {
  readonly graph: Pick<LiveRunGraph, 'storage' | 'frontierStore'>
  readonly run: { readonly id: string }
  readonly routes: RunCoverageSummaryInput['routes']
  readonly staticSurface: { readonly routeIr: RunCoverageSummaryInput['moduleRoutes'] }
  readonly metrics: { readonly terminationReason: string }
}): RunCoverageSummary {
  const { graph, run } = session
  const checkpoint = readSurfaceCheckpoint(graph.frontierStore)
  // A summary of zero verdicts must mean none was reached, never that the record of them could not be read.
  if (checkpoint.kind === 'invalid')
    throw new Error(`surface checkpoint is invalid (${checkpoint.reason})`)
  return buildRunCoverageSummary({
    routes: session.routes,
    moduleRoutes: session.staticSurface.routeIr,
    observed: observedRunExchangeGroups(graph.storage.db, run.id),
    operations: checkpoint.kind === 'loaded' ? checkpoint.surface.operations : [],
    stopReason: session.metrics.terminationReason,
  })
}

/**
 * Session-open resume: the surface checkpoint a prior session of the run (a `budget_paused` one re-opened), or an explicit
 * prior run, saved. A prior run's row is copied into this run's store; the seam bridge then restores its ledger from it. No
 * checkpoint is a clean no-op; a corrupt one resumes nothing and records why.
 */
export function resumeRunFrontierOnOpen(
  graph: Pick<LiveRunGraph, 'storage' | 'frontierStore' | 'trace'>,
  runId: string,
  priorRunId: string = runId,
): { readonly operations: number } | null {
  const own = graph.frontierStore
  const prior =
    priorRunId === runId
      ? readSurfaceCheckpoint(own)
      : copySurfaceCheckpoint({ db: own.db, runId: priorRunId }, own)
  switch (prior.kind) {
    case 'absent':
    case 'kept':
      return null
    case 'invalid':
      graph.storage.event(
        runId,
        'seam.frontier.resume_refused',
        'The saved surface checkpoint failed its integrity check; nothing was resumed.',
        { priorRunId, violation: prior.reason },
      )
      return null
    case 'loaded': {
      const operations = prior.surface.operations.length
      graph.trace.count('seam.frontier.resumed', operations)
      graph.storage.event(
        runId,
        'seam.frontier.resumed',
        'Resumed run read its saved surface checkpoint.',
        { priorRunId, operations },
      )
      return { operations }
    }
    default:
      return assertNever(prior, 'surface checkpoint read')
  }
}
