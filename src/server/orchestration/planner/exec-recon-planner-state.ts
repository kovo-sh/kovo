import type { CheckCoverage } from '../../../domain.ts'
import type { Grant } from '../../boundary/transport/broker.ts'
import {
  RunOrchestrationStateStore,
  type StructuredStepTarget,
} from '../assignments/exec-dispatch.ts'
import {
  ExecServiceModule,
  type ExecActiveJob,
  type ExecCoordinatorTask,
  type ExecCoreServices,
} from '../exec-exchange.ts'
import type { NamedSecret } from '../../redact.ts'
import type { SpawnTaskOptions, SupervisedTask } from '../../run-actor.ts'
import type { Assignment, Run } from '../../store.ts'

export type Active = ExecActiveJob
export type CoordinatorTask = ExecCoordinatorTask

export interface ExecReconPlannerHost extends ExecCoreServices {
  /** Shared unified per-run orchestration state store (Move O5). */
  runState?: RunOrchestrationStateStore
  active: Map<string, Active>
  coordinator: Map<string, CoordinatorTask>
  approvedOriginsSet: (run: Run) => Set<string>
  authorize: (job: Active) => boolean
  currentCoordinator: (runId: string, task: CoordinatorTask) => boolean
  buildGrant: (
    job: Active,
    run: Run,
    permittedAtAdmission: ReadonlySet<string>,
  ) => { grant: Grant; secrets: NamedSecret[]; currentSecrets: () => NamedSecret[] }
  projectReposMount: (projectId: string) => { reposDir?: string; mountedRepos: string[] }
  completeWorker: (
    worker: Assignment,
    run: Run,
    outcome: string,
    evidenceIds: string[],
    checks?: CheckCoverage[],
    secrets?: readonly NamedSecret[],
  ) => void
  shouldCoordinatorAnswer: (content: string) => boolean
  resetBoardHops: (run: Run) => void
  spawnRunTask?: <T = void>(
    runId: string,
    label: string,
    fn: (signal: AbortSignal) => Promise<T> | T,
    options?: SpawnTaskOptions,
  ) => SupervisedTask<T>
}

/** Root of the `ExecReconPlanner` class chain: per-run planner state, its disposal, and lifecycle hooks. */
export abstract class ExecReconPlannerState extends ExecServiceModule<ExecReconPlannerHost> {
  private readonly ownRunState?: RunOrchestrationStateStore
  private get runState(): RunOrchestrationStateStore {
    return this.host.runState ?? this.ownRunState ?? new RunOrchestrationStateStore()
  }
  protected readonly structuredStepTargets = new Map<string, StructuredStepTarget[]>()
  protected get quarantinedOriginsByRun() {
    return this.runState.mapView('quarantinedOrigins')
  }
  protected get stepIdsByRun() {
    return this.runState.mapView('stepIds')
  }
  private get runLifecycleUnsubs() {
    return this.runState.mapView('runLifecycleUnsub')
  }
  private readonly emittedPreconditionUnmetByRun = new Map<string, Set<string>>()

  protected emitPreconditionUnmet(
    runId: string,
    input: {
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
    },
  ): void {
    let seen = this.emittedPreconditionUnmetByRun.get(runId)
    if (!seen) {
      seen = new Set<string>()
      this.emittedPreconditionUnmetByRun.set(runId, seen)
    }
    if (seen.has(input.dedupeKey)) return
    seen.add(input.dedupeKey)
    const method = (input.method ?? 'ANY').toUpperCase()
    const route = input.route?.trim() || '*'
    const skippedCount = Math.max(1, Math.floor(input.skippedCount ?? 1))
    try {
      this.storage.event(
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
    } catch {
      /* observational telemetry is best-effort */
    }
  }

  constructor(host: ExecReconPlannerHost) {
    super(host)
    if (!host.runState) this.ownRunState = new RunOrchestrationStateStore()
  }

  /**
   * Single-call eviction of all per-run planner state for `runId` (reclaims step checkpoints
   * and unsubscribes lifecycle hooks atomically via `RunOrchestrationStateStore`).
   */
  clearRunState(runId: string): void {
    const state = this.runState.get(runId)
    if (state?.stepIds) {
      for (const stepId of state.stepIds) this.structuredStepTargets.delete(stepId)
    }
    this.emittedPreconditionUnmetByRun.delete(runId)
    if (this.ownRunState) {
      this.ownRunState.disposeRun(runId)
    } else if (state) {
      // Clear planner-owned fields while letting Execution's disposeRun own full record deletion.
      if (state.runLifecycleUnsub) {
        try {
          state.runLifecycleUnsub()
        } catch {
          /* ignore */
        }
        state.runLifecycleUnsub = undefined
      }
      state.quarantinedOrigins = undefined
      state.stepIds = undefined
    }
  }

  protected trackRunLifecycle(runId: string): void {
    if (this.runLifecycleUnsubs.has(runId)) return
    const onRunEventFn = (
      this.storage as unknown as {
        onRunEvent?: (
          runId: string,
          fn: (event: { kind?: string; detail?: Record<string, unknown> }) => void,
        ) => () => void
      }
    ).onRunEvent
    if (typeof onRunEventFn !== 'function') return
    const unsub = onRunEventFn.call(this.storage, runId, event => {
      const kind = typeof event?.kind === 'string' ? event.kind : ''
      if (kind !== 'report.complete' && kind !== 'report.partial' && !kind.startsWith('run.'))
        return
      try {
        const current = this.storage.run(runId)
        if (
          current.status === 'complete' ||
          current.status === 'failed' ||
          current.status === 'stopped'
        ) {
          this.clearRunState(runId)
        }
      } catch {
        this.clearRunState(runId)
      }
    })
    this.runLifecycleUnsubs.set(runId, unsub)
  }

  protected abstract noteLifecycleWarning(
    runId: string,
    hook: string,
    error: unknown,
    extra?: Record<string, unknown>,
  ): void
}
