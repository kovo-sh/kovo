import { endpointSources } from '../../../domain.ts'
import { isSensitiveRepoEntry, isSensitiveRepoRelativePath } from '../../safety-primitives.ts'; export { isSensitiveRepoEntry, isSensitiveRepoRelativePath }
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import {
  collectAllPages,
  structuredCoverageKey,
  type StructuredStepTarget,
} from '../assignments/exec-dispatch.ts'
import type { ResolvedModelProfile } from '../../runtime/llm/model-settings.ts'
import { resolveRunPersonas } from '../../boundary/custody/vault.ts'
import type { ChainStep, Run, Store } from '../../store.ts'
import type { CoordinatorTask } from './exec-recon-planner-state.ts'
import { ExecReconPlannerPhase0 } from './exec-recon-planner-phase0.ts'
import { startReconCoordinatorChat } from './exec-recon-planner-coordinator.ts'
import { supersededRevisionDetail, taskHoldsRun } from '../run-revision-ownership.ts'

// Facade: the planner is split into a class chain (state -> quarantine -> phase0 -> this) plus
// free-function modules; every previously exported symbol is re-exported here unchanged.
export type { ExecReconPlannerHost } from './exec-recon-planner-state.ts'
export { prioritizePhase0Origins, sortPersonasLowPrivFirst } from './exec-recon-planner-phase0.ts'

/**
 * Normalize concrete resource ID segments (UUIDs, ULIDs, numeric IDs, opaque tokens, prefixed IDs,
 * and framework param templates) to `:id` via the canonical `normalizeRouteTemplate`.
 */
export function normalizeConfirmedRouteTemplate(path?: string | null): string {
  return normalizeRouteTemplate(path, { preserveCase: false })
}

export class ExecReconPlanner extends ExecReconPlannerPhase0 {
  /** Emit structured warning telemetry for non-fatal planner lifecycle failures (never silent catch). */
  protected noteLifecycleWarning(
    runId: string,
    hook: string,
    error: unknown,
    extra: Record<string, unknown> = {},
  ): void {
    const reason = (error instanceof Error ? error.message : String(error)).slice(0, 240)
    try {
      this.storage.event(
        runId,
        'planner.lifecycle_warning',
        `Planner lifecycle hook "${hook}" failed: ${reason}`,
        { hook, error: reason, ...extra },
      )
    } catch { /* run may already be deleted */ }
  }

  /**
   * Bind structured `(origin, METHOD, route, class)` target(s) to a chain step at creation time
   * so coverage, confirmed-exclusion, and bounded-retry accounting never depend on prose parsing.
   */
  registerStepTargets(
    runId: string,
    stepId: string,
    targets: readonly StructuredStepTarget[],
  ): void {
    const deduped: StructuredStepTarget[] = []
    const seen = new Set<string>()
    for (const raw of targets) {
      const origin = (raw.origin ?? '').trim()
      const method = (raw.method ?? 'ANY').trim().toUpperCase() || 'ANY'
      const rawRoute = (raw.route ?? '').trim().replace(/^[A-Za-z]+\s+/, '')
      const route = normalizeConfirmedRouteTemplate(rawRoute)
      const vulnClass = (raw.vulnClass ?? '').trim() || 'unknown'
      if (!origin || !route) continue
      const target: StructuredStepTarget = { origin, method, route, vulnClass }
      const key = structuredCoverageKey(target)
      if (seen.has(key)) continue
      seen.add(key)
      deduped.push(target)
    }
    if (!deduped.length) return
    this.trackRunLifecycle(runId)
    this.structuredStepTargets.set(stepId, deduped)
    const stepIds = this.stepIdsByRun.get(runId) ?? new Set<string>()
    stepIds.add(stepId)
    this.stepIdsByRun.set(runId, stepIds)
  }

  /** Pre-v9 hook: Phase-0 for every unmapped live run (white-box included), then the fresh row so v9 bootstraps from the mapped surface.
   *  A revise / scope edit that landed meanwhile supersedes the task: it is aborted and throws, so no session opens on
   *  the successor's revisions. */
  async prepareRunForV9(run: Run, task: CoordinatorTask): Promise<ReturnType<Store['run']>> {
    if (this.needsPhase0BeforeV9(run)) await this.runPhase0IfNeeded(run, task)
    const fresh = this.storage.run(run.id)
    if (taskHoldsRun(task, fresh)) return fresh
    task.controller.abort()
    const detail = supersededRevisionDetail(task, fresh)
    this.storage.event(run.id, 'run.session.superseded', 'Run task superseded during preparation; the successor owns the run.', detail)
    throw new Error('Run task superseded by a newer goal or scope revision.')
  }

  /** Phase-0 runs before v9 until the live surface is mapped (local-lab included). Linked repos / JSON OpenAPI specs never skip it (white-box + authenticated
   *  scans still need the browser crawl); only a pre-seeded declared (non-`surface_probe`) surface covering every approved persona-allowlisted origin does. */
  needsPhase0BeforeV9(run: Run): boolean {
    if (run.phase0CompletedAt || run.capabilityTier === 0) return false
    const mapped = (origin?: string) => endpointSources.some(source => source !== 'surface_probe' && this.storage.listEndpoints(run.id, { source, ...(origin ? { origin } : {}), limit: 1 }).length > 0)
    if (!mapped()) return true
    return [...resolveRunPersonas(this.storage, run.projectId, run.approvedPersonaIds).values()].some(p => p.originAllowlist.some(o => !mapped(o) && run.candidates.some(c => c.origin === o && run.approved.includes(c.id))))
  }

  protected async runStandalonePhase0(run: Run, task: CoordinatorTask): Promise<void> {
    const freshRun = this.storage.run(run.id)
    const approvedAssets = freshRun.candidates.filter(c => freshRun.approved.includes(c.id))
    const approvedOrigins = new Set(approvedAssets.map(a => a.origin))
    if (freshRun.phase0CompletedAt || approvedOrigins.size === 0) return
    const { claimed, job } = this.claimThreatModelWorker(freshRun, approvedAssets, task, 'Phase-0 Surface Discovery',
      `Map the deterministic surface (endpoints, JS, forms, subdomains) of ${approvedAssets.length} approved hosts before planning.`)
    try {
      const { grant, secrets } = this.host.buildGrant(job, freshRun, approvedOrigins)
      const { reposDir } = this.host.projectReposMount(freshRun.projectId)
      const outcome = await this.runPhase0IfNeeded(freshRun, task, { job, claimed, approvedOrigins, approvedAssets, reposDir, grant, secrets })
      if (this.storage.worker(claimed.id).status !== 'running') return
      const latest = this.storage.run(freshRun.id)
      const endpoints = this.storage.listEndpoints(freshRun.id, { limit: 250 }).length
      this.host.completeWorker(claimed, latest, latest.phase0CompletedAt
        ? `Phase-0 surface discovery mapped ${endpoints}${endpoints >= 250 ? '+' : ''} endpoints across ${approvedOrigins.size} approved hosts.`
        : 'Phase-0 surface discovery did not complete; planning continues from the approved roots.', [], undefined, outcome.secrets)
    } finally {
      this.host.active.delete(claimed.id)
    }
  }

  /** Routes bound to the step via `registerStepTargets`; steps without structured targets name no routes (no prose parsing). */
  stepMentionedRoutes(step: Pick<ChainStep, 'title' | 'hypothesis'> & { id?: string }): string[] {
    const structured = step.id ? this.structuredStepTargets.get(step.id) : undefined
    if (!structured) return []
    return [...new Set(structured.map(t => normalizeConfirmedRouteTemplate(t.route)).filter(Boolean))]
  }

  pageAll<T>(fetchPage: (offset: number, limit: number) => readonly T[], pageSize = 500): T[] {
    return collectAllPages(fetchPage, pageSize)
  }


  // --- Coordinator Chat ---

  startCoordinator(run: Run, profiles: readonly ResolvedModelProfile[]) {
    startReconCoordinatorChat(this.host, run, profiles)
  }
}
