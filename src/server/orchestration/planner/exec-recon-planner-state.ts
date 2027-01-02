import type { CheckCoverage } from '../../../domain.ts'
import { isOk } from '../../core/fx/result.ts'
import { tryRecordEvent } from '../../core/fx/try-store.ts'
import type { Grant } from '../../boundary/transport/broker.ts'
import { isWireTimeout } from '../../boundary/transport/origin-budget-breaker.ts'
import { phase0TransportDeadReason } from '../../discovery/providers/phase0/edge-wall.ts'
import type { Phase0DeadHostRecord } from '../../discovery/providers/phase0/types.ts'
import type { V9PriorQuarantine } from '../../engine/live-seam-helpers.ts'
import type { ActiveJobs } from '../active-jobs.ts'
import type { readReposMount } from '../execution-grants.ts'
import type { ExecAdmittedJob, ExecCoordinatorTask, ExecCoreServices } from '../exec-exchange.ts'
import type { HiddenText } from '../../core/redact/hidden-text.ts'
import type { NamedSecret } from '../../redact.ts'
import type { SpawnTaskOptions, SupervisedTask } from '../../run-actor.ts'
import type { Assignment, Run, Store } from '../../store.ts'

export type Active = ExecAdmittedJob
export type CoordinatorTask = ExecCoordinatorTask

export interface ExecReconPlannerHost extends ExecCoreServices {
  active: Pick<ActiveJobs, 'admit'>
  coordinator: Map<string, CoordinatorTask>
  authorize: (job: Active) => boolean
  currentCoordinator: (runId: string, task: CoordinatorTask) => boolean
  buildGrant: (
    job: Active,
    run: Run,
    permittedAtAdmission: ReadonlySet<string>,
  ) => { grant: Grant; secrets: NamedSecret[]; currentSecrets: () => NamedSecret[] }
  readReposMount: (projectId: string) => ReturnType<typeof readReposMount>
  completeWorker: (
    worker: Assignment,
    run: Run,
    outcome: HiddenText,
    evidenceIds: string[],
    checks?: CheckCoverage[],
  ) => void
  /** Supervised per-run task spawner (`RunActor.spawn`); required so coordinator turns never detach. */
  spawnRunTask: <T = void>(
    runId: string,
    label: string,
    fn: (signal: AbortSignal) => Promise<T> | T,
    options?: SpawnTaskOptions,
  ) => SupervisedTask<T>
}

/** The planner's entire per-run state, keyed by run id; evicted as a unit by `clearPlannerRunState`. */
export interface PlannerRunState {
  /** Dedupe keys of `coverage.precondition_unmet` events already emitted per run. */
  readonly emittedPreconditionUnmet: Map<string, Set<string>>
  /** Per-run Phase-0 `transport_dead` origins (no HTTP response on any sampled path), keyed by origin. */
  readonly transportDead: Map<string, Map<string, V9PriorQuarantine>>
}

export function createPlannerRunState(): PlannerRunState {
  return { emittedPreconditionUnmet: new Map(), transportDead: new Map() }
}

/** Single-call eviction of all per-run planner state for `runId`. */
export function clearPlannerRunState(state: PlannerRunState, runId: string): void {
  state.emittedPreconditionUnmet.delete(runId)
  state.transportDead.delete(runId)
}

export type PreconditionUnmet = {
  dedupeKey: string
  origin: string
  precondition: 'tier' | 'persona_count' | 'browser' | 'canary'
  vulnClass: string
  required: string
  observed: string
  method?: string
  route?: string
  skippedCount?: number
  source: string
}

/** Emit one deduped `coverage.precondition_unmet` event per `(runId, dedupeKey)`. */
export function emitPreconditionUnmet(
  storage: Store,
  state: PlannerRunState,
  runId: string,
  input: PreconditionUnmet,
): void {
  let seen = state.emittedPreconditionUnmet.get(runId)
  if (!seen) {
    seen = new Set<string>()
    state.emittedPreconditionUnmet.set(runId, seen)
  }
  if (seen.has(input.dedupeKey)) return
  const method = (input.method ?? 'ANY').toUpperCase()
  const route = input.route?.trim() || '*'
  const skippedCount = Math.max(1, Math.floor(input.skippedCount ?? 1))
  const recorded = tryRecordEvent(
    storage,
    runId,
    'coverage.precondition_unmet',
    `Precondition unmet (${input.precondition}: need ${input.required}, got ${input.observed}) skipped ${input.vulnClass} on ${method} ${route}.`,
    {
      origin: input.origin,
      precondition: input.precondition,
      vulnClass: input.vulnClass,
      class: input.vulnClass,
      method,
      route,
      required: input.required,
      observed: input.observed,
      skippedCount,
      source: input.source,
    },
  )
  // An event that was not stored is tried again when the gap is met again.
  if (isOk(recorded)) seen.add(input.dedupeKey)
}

/**
 * Record the Phase-0 `transport_dead` origins of `runId`: the ONE reachability fact the host acts on
 * (`liveOrigins = approved \ transport_dead`). Origins that answered at all (401 / 403 roots, edge walls, 52x
 * origin-down) are reachable and never recorded; out-of-scope rows are dropped.
 */
export function recordPhase0TransportDead(
  state: PlannerRunState,
  runId: string,
  deadHosts: readonly Phase0DeadHostRecord[],
  approvedOrigins: ReadonlySet<string>,
): void {
  const recorded = state.transportDead.get(runId) ?? new Map<string, V9PriorQuarantine>()
  for (const dead of deadHosts) {
    const reason = phase0TransportDeadReason(dead.reason)
    if (!reason || !approvedOrigins.has(dead.origin)) continue
    // Only a wire timeout is tarpit evidence; a refused / DNS-failed origin fails fast on its own.
    const errorName = reason.slice(reason.indexOf(':') + 1)
    const cause = isWireTimeout({ name: errorName }) ? 'transport_timeout' : 'fast_fail'
    recorded.set(dead.origin, {
      origin: dead.origin,
      source: 'phase0_dead_host',
      cause,
      detail: reason,
    })
  }
  if (recorded.size > 0) state.transportDead.set(runId, recorded)
}

/** The run's Phase-0 `transport_dead` origins (`RunGraph.priorQuarantine`: breaker seeding + `$0` preflight). */
export function transportDeadOrigins(state: PlannerRunState, runId: string): V9PriorQuarantine[] {
  return [...(state.transportDead.get(runId)?.values() ?? [])]
}

/** Emit structured warning telemetry for non-fatal planner lifecycle failures (never silent catch). */
export function noteLifecycleWarning(
  storage: Store,
  runId: string,
  hook: string,
  error: unknown,
  extra: Record<string, unknown> = {},
): void {
  // kovo-cap: render:lifecycle-warning-event-summary-line
  const reason = (error instanceof Error ? error.message : String(error)).slice(0, 240)
  try {
    storage.event(
      runId,
      'planner.lifecycle_warning',
      `Planner lifecycle hook "${hook}" failed: ${reason}`,
      {
        hook,
        error: reason,
        ...extra,
      },
    )
  } catch {
    /* run may already be deleted */
  }
}
