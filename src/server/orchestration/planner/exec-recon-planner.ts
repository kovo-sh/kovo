import { endpointSources } from '../../../domain.ts'
import { isSensitiveRepoEntry, isSensitiveRepoRelativePath } from '../../safety-primitives.ts'; export { isSensitiveRepoEntry, isSensitiveRepoRelativePath }
import type { ResolvedModelProfile } from '../../runtime/llm/model-settings.ts'
import { resolveRunPersonas } from '../../boundary/custody/vault.ts'
import type { V9PriorQuarantine } from '../../engine/live-seam-helpers.ts'
import type { Run, Store } from '../../store.ts'
import {
  clearPlannerRunState,
  createPlannerRunState,
  transportDeadOrigins,
  type CoordinatorTask,
  type ExecReconPlannerHost,
  type PlannerRunState,
} from './exec-recon-planner-state.ts'
import { recordSkippedSurfaceMap } from '../../discovery/providers/phase0/surface-map-trace.ts'
import { redact } from '../../redact.ts'
import {
  claimThreatModelWorker,
  openSurfaceMapTimeline,
  runPhase0InWorker,
  type Phase0Context,
  type Phase0Outcome,
} from './exec-recon-planner-phase0.ts'
import { startReconCoordinatorChat } from './exec-recon-planner-coordinator.ts'
import { supersededRevisionDetail, taskHoldsRun } from '../run-revision-ownership.ts'

// Facade: composes the free-function modules (state / phase0 / coordinator) over one explicit `PlannerRunState`;
// every previously exported symbol is re-exported here unchanged.
export type { ExecReconPlannerHost } from './exec-recon-planner-state.ts'
export { prioritizePhase0Origins, sortPersonasLowPrivFirst } from './exec-recon-planner-phase0.ts'

type Phase0SkipReason = Parameters<typeof recordSkippedSurfaceMap>[1]

export class ExecReconPlanner {
  private readonly state: PlannerRunState = createPlannerRunState()

  private readonly host: ExecReconPlannerHost

  constructor(host: ExecReconPlannerHost) {
    this.host = host
  }

  /** Single-call eviction of all per-run planner state for `runId`. */
  clearRunState(runId: string): void {
    clearPlannerRunState(this.state, runId)
  }

  /** The run's Phase-0 `transport_dead` origins (`RunGraph.priorQuarantine`: breaker seeding + `$0` preflight). */
  transportDeadOrigins(runId: string): V9PriorQuarantine[] {
    return transportDeadOrigins(this.state, runId)
  }

  /** Pre-v9 hook: Phase-0 for every unmapped live run (white-box included), then the fresh row so v9 bootstraps from the mapped surface.
   *  A revise / scope edit that landed meanwhile supersedes the task: it is aborted and throws, so no session opens on
   *  the successor's revisions. */
  async prepareRunForV9(run: Run, task: CoordinatorTask): Promise<ReturnType<Store['run']>> {
    const skip = this.phase0SkipReason(run)
    if (skip === null) await this.runPhase0IfNeeded(run, task)
    else this.recordPhase0Skipped(run.id, skip)
    const fresh = this.host.storage.run(run.id)
    if (taskHoldsRun(task, fresh)) return fresh
    task.controller.abort()
    const detail = supersededRevisionDetail(task, fresh)
    this.host.storage.event(run.id, 'run.session.superseded', 'Run task superseded during preparation; the successor owns the run.', detail)
    throw new Error('Run task superseded by a newer goal or scope revision.')
  }

  /** Phase-0 runs before v9 until the live surface is mapped (local-lab included). Linked repos / JSON OpenAPI specs never skip it (white-box + authenticated
   *  scans still need the browser crawl); only a pre-seeded declared (non-`surface_probe`) surface covering every approved persona-allowlisted origin does.
   *  Returns why Phase-0 is skipped; `null` when it must run. */
  phase0SkipReason(run: Run): Phase0SkipReason | null {
    const storage = this.host.storage
    if (run.phase0CompletedAt) return 'already_mapped'
    if (run.capabilityTier === 0) return 'live_requests_not_allowed'
    const mapped = (origin?: string) =>
      endpointSources.some(
        source =>
          source !== 'surface_probe' &&
          storage.listEndpoints(run.id, { source, ...(origin ? { origin } : {}), limit: 1 }).length > 0,
      )
    if (!mapped()) return null
    const approvedOrigin = (o: string) => run.candidates.some(c => c.origin === o && run.approved.includes(c.id))
    const unmappedPersonaOrigin = [...resolveRunPersonas(storage, run.projectId, run.approvedPersonaIds).values()].some(p =>
      p.originAllowlist.some(o => !mapped(o) && approvedOrigin(o)),
    )
    return unmappedPersonaOrigin ? null : 'declared_surface_covers_target'
  }

  private recordPhase0Skipped(runId: string, reason: Phase0SkipReason): void {
    recordSkippedSurfaceMap(openSurfaceMapTimeline(this.host.storage, runId, redact), reason)
  }

  /** Phase-0 surface discovery (`runPhase0InWorker`); without `ctx` it claims its own `threat_model` worker. */
  async runPhase0IfNeeded(run: Run, task: CoordinatorTask): Promise<void>
  async runPhase0IfNeeded(run: Run, task: CoordinatorTask, ctx: Phase0Context): Promise<Phase0Outcome>
  async runPhase0IfNeeded(run: Run, task: CoordinatorTask, ctx?: Phase0Context): Promise<Phase0Outcome | void> {
    return ctx ? runPhase0InWorker(this.host, this.state, run, task, ctx) : this.runStandalonePhase0(run, task)
  }

  private async runStandalonePhase0(run: Run, task: CoordinatorTask): Promise<void> {
    const { host } = this
    const freshRun = host.storage.run(run.id)
    const approvedAssets = freshRun.candidates.filter(c => freshRun.approved.includes(c.id))
    const approvedOrigins = new Set(approvedAssets.map(a => a.origin))
    if (freshRun.phase0CompletedAt) return this.recordPhase0Skipped(run.id, 'already_mapped')
    if (approvedOrigins.size === 0) return
    const { claimed, job } = claimThreatModelWorker(host, freshRun, approvedAssets, task, 'Phase-0 Surface Discovery',
      `Map the deterministic surface (endpoints, JS, forms, subdomains) of ${approvedAssets.length} approved hosts before planning.`)
    try {
      const { grant, secrets } = host.buildGrant(job, freshRun, approvedOrigins)
      const { reposDir } = host.projectReposMount(freshRun.projectId)
      const ctx = { job, claimed, approvedOrigins, approvedAssets, reposDir, grant, secrets }
      const outcome = await runPhase0InWorker(host, this.state, freshRun, task, ctx)
      if (host.storage.worker(claimed.id).status !== 'running') return
      const latest = host.storage.run(freshRun.id)
      const endpoints = host.storage.listEndpoints(freshRun.id, { limit: 250 }).length
      host.completeWorker(claimed, latest, latest.phase0CompletedAt
        ? `Phase-0 surface discovery mapped ${endpoints}${endpoints >= 250 ? '+' : ''} endpoints across ${approvedOrigins.size} approved hosts.`
        : 'Phase-0 surface discovery did not complete; planning continues from the approved roots.', [], undefined, outcome.secrets)
    } finally {
      host.active.delete(claimed.id)
    }
  }

  startCoordinator(run: Run, profiles: readonly ResolvedModelProfile[]) {
    startReconCoordinatorChat(this.host, run, profiles)
  }
}
