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
  type RunCoverageSurface,
} from '../../shared/coverage-summary.ts'
import { assertNever } from '../../shared/run-status.ts'
import { concreteIdentityOf, OperationTemplateIndex } from '../core/coverage/operation-identity.ts'
import {
  surfaceOutcomeOf,
  type SurfaceOperationRecord,
  type SurfacePhase,
} from '../core/coverage/surface-ledger-types.ts'
import type { CanonicalOrigin } from '../core/ports/floor-and-load.ts'
import { splitLeadOperationKey } from '../core/url/lead-operation-key.ts'
import { normalizeRouteTemplate } from '../core/url/route-template.ts'
import type { RouteGuardIRRecord } from '../discovery/route-ir/types.ts'
import {
  mountedSpellingsOf,
  placeOf,
  type MountedSpelling,
} from '../engine/coding-swarm/mounted-source-spelling.ts'
import {
  copySurfaceCheckpoint,
  readSurfaceCheckpoint,
  type RestorableSurface,
  type SurfaceCheckpointRead,
} from '../engine/coding-swarm/seam-surface-checkpoint.ts'
import type { LiveRunGraph } from '../engine/live-bootstrap.ts'
import type { GridRoute } from '../engine/proxy-grid.ts'
import { redact, type NamedSecret } from '../redact.ts'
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

/** Seen by this run, in this session or an earlier one of it (a prior run reports its own). */
const isOwnFact = ({ phase }: { readonly phase: SurfacePhase }): boolean => phase !== 'prior_run'

/** One outcome per distinct `(operation, oracle, persona)` a round of this run judged. */
function provedOutcomesOf(
  operations: readonly Pick<SurfaceOperationRecord, 'proofs'>[],
): RunCoverageOutcomeClass[] {
  return operations.flatMap(({ proofs }) => {
    const byClaim = new Map<string, RunCoverageOutcomeClass[]>()
    for (const { phase, oracle, persona, verdict } of proofs) {
      if (!isOwnFact({ phase })) continue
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
  /** The surface the run saved (`absent`: no swarm session closed). */
  readonly checkpoint: Exclude<SurfaceCheckpointRead, { readonly kind: 'invalid' }>
  /** The run's secrets, removed from every route name. */
  readonly secrets: readonly NamedSecret[]
  readonly stopReason: string
}

/**
 * Whether a spec, the source or the browser named the route. An address only the browser opened and the app answered
 * nothing but `404` on is one an agent guessed: no page or file of the app names it.
 */
const isFound = ({ sources, answers }: SurfaceOperationRecord): boolean =>
  sources.some(s => s !== 'wire_index') ||
  (sources.length > 0 && !(answers.length > 0 && answers.every(a => a.status === 404)))

/**
 * The surface as if the run had never paused. `mountedSpellingsOf` takes only an answer of this session as the live target's word,
 * since work goes on from what is true now; a report speaks of the whole run. Another run's answers stay that run's.
 */
const asOneSession = ({ operations, mounts }: RestorableSurface): RestorableSurface => ({
  operations: operations.map(o => ({
    ...o,
    answers: o.answers.map(a => (isOwnFact(a) ? { ...a, phase: 'live' as const } : a)),
  })),
  mounts,
})

/** Whether a proof of this run came to a judgment on it, whatever it was (`host_unarmed`: none did). */
const isProved = ({ proofs }: SurfaceOperationRecord): boolean =>
  proofs.some(p => isOwnFact(p) && p.verdict.kind !== 'host_unarmed')

/** One route of the report; `record` is `null` for a mounted operation nothing named or sent on its own. */
interface CountedRoute extends MountedSpelling {
  readonly origin: CanonicalOrigin
}

const routeKeyOf = ({ origin, operation }: CountedRoute): string => placeOf(origin, operation.key)

/**
 * Reads the operations a route counts as. Source spells a route without the prefix the app mounts it under, so
 * `/users` and `/en/users` are one route: the prefixed one, where requests arrive. They are one only when the app's
 * answers showed it (`mountedSpellingsOf`). Served under several mounts it is one route per mount, each requested and
 * proved on its own. A route no mount has on record stays its own and is listed: a page and an API route can have the
 * same name. So does a spelling that a proof judged.
 */
function countedRoutesOf({
  operations,
  mounts,
}: RestorableSurface): (o: SurfaceOperationRecord) => readonly CountedRoute[] {
  const spellingsOf = mountedSpellingsOf(operations, mounts)
  // Each step puts a mount in front, so the path grows until no longer spelling is on record.
  const countedAs = (o: SurfaceOperationRecord): readonly CountedRoute[] => {
    const { origin, operation } = o.identity
    const mounted = isProved(o) ? [] : spellingsOf(o)
    if (mounted.every(m => m.record === null)) return [{ origin, operation, record: o }]
    return mounted.flatMap(m => (m.record === null ? [{ origin, ...m }] : countedAs(m.record)))
  }
  return countedAs
}

/** The operations this run sent a request to: one an answer or a judged proof shows, or a recorded exchange reached. */
function requestedKeysOf(
  operations: readonly SurfaceOperationRecord[],
  observed: readonly ObservedExchangeGroup[],
): ReadonlySet<string> {
  const templates = new Map<CanonicalOrigin, OperationTemplateIndex>()
  for (const { origin, operation } of operations.map(o => o.identity)) {
    const index = templates.get(origin) ?? new OperationTemplateIndex()
    index.add(operation)
    templates.set(origin, index)
  }
  const exchanged = observed.flatMap(({ origin, method, pathAndQuery }) => {
    const out = concreteIdentityOf({ origin, method, path: pathAndQuery }, templates)
    return out.kind === 'identified' ? [out.identity.key] : []
  })
  const answered = operations.filter(o => o.answers.some(isOwnFact) || isProved(o))
  return new Set<string>([...exchanged, ...answered.map(o => o.identity.key)])
}

/** The routes the run found, requested and proved, and the names of those it never requested, by path. */
function coverageSurfaceOf(
  saved: RestorableSurface,
  { observed, secrets }: Pick<RunCoverageSummaryInput, 'observed' | 'secrets'>,
): RunCoverageSurface {
  const surface = asOneSession(saved)
  const requestedKeys = requestedKeysOf(surface.operations, observed)
  const counted = surface.operations.filter(isFound).flatMap(countedRoutesOf(surface))
  const found = [...new Map(counted.map(r => [routeKeyOf(r), r])).values()]
  const isOneOrigin = new Set(found.map(r => r.origin)).size <= 1
  const notRequested = found
    .filter(r => !requestedKeys.has(routeKeyOf(r)))
    .map(({ origin, operation }) => {
      const { method, path } = splitLeadOperationKey(operation.key)
      return { method, address: isOneOrigin ? path : `${origin}${path}` }
    })
    .sort((a, b) => a.address.localeCompare(b.address) || a.method.localeCompare(b.method))
    .map(({ method, address }) => redact(`${method} ${address}`, secrets))
  return {
    kind: 'recorded',
    found: found.length,
    requested: found.length - notRequested.length,
    proved: found.filter(r => r.record !== null && isProved(r.record)).length,
    notRequested,
  }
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

  const saved = input.checkpoint.kind === 'loaded' ? input.checkpoint.surface : null
  const outcomes: Record<RunCoverageOutcomeClass, number> = { ...ZERO_OUTCOMES }
  for (const outcome of provedOutcomesOf(saved?.operations ?? [])) outcomes[outcome] += 1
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
    surface: saved === null ? { kind: 'not_recorded' } : coverageSurfaceOf(saved, input),
  }
}

/** Read the session's attested inputs (routes, route IR, exchanges, surface checkpoint) and build its summary. */
export function collectRunCoverageSummary(session: {
  readonly graph: Pick<LiveRunGraph, 'storage' | 'frontierStore'>
  readonly run: { readonly id: string }
  readonly routes: RunCoverageSummaryInput['routes']
  readonly staticSurface: { readonly routeIr: RunCoverageSummaryInput['moduleRoutes'] }
  readonly metrics: { readonly terminationReason: string }
  readonly secrets: readonly NamedSecret[]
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
    checkpoint,
    secrets: session.secrets,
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
