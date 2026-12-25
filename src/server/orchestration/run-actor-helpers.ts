/**
 * C15 split of `src/server/run-actor.ts` — stateless per-run helpers extracted from `execution.ts`:
 * Phase A floor wall-clock sizing, tenant + kill-switch helpers, worker spawn rollback, tracked-active checks, and the
 * Tier 3 approval fact / decided-by builders. `run-actor.ts` re-exports every symbol here unchanged.
 */
import type { CanonicalOrigin } from '../core/ports/floor-and-load.ts'
import {
  buildApprovalRequestFacts,
  computeHostApprovalRiskFloor,
  type ApprovalDecidedBy,
  type ApprovalRequestFacts,
  type Tier3ApprovalEvaluation,
} from '../boundary/transport/approval-judge.ts'
import { classifyRequestMutation } from '../boundary/transport/request-admission.ts'
import type { Assignment, Run, Store } from '../store.ts'
import type { TrackedActiveRunChecks } from './run-actor-types.ts'

// past the short-run threshold: share of extra wall clock (<= 210s cap)
export const PHASE_A_FLOOR_MIN_WALL_CLOCK_MS = 15_000
export const PHASE_A_FLOOR_MAX_WALL_CLOCK_MS = 75_000
export const PHASE_A_FLOOR_WALL_CLOCK_SHARE = 0.12

export function resolvePhaseAFloorWallClockMs(
  maxDurationMs: number | undefined,
  options: { hasProfiles: boolean },
): number | undefined {
  if (!options.hasProfiles) return undefined
  if (typeof maxDurationMs === 'number' && Number.isFinite(maxDurationMs) && maxDurationMs > 0) {
    return Math.max(
      PHASE_A_FLOOR_MIN_WALL_CLOCK_MS,
      Math.min(
        PHASE_A_FLOOR_MAX_WALL_CLOCK_MS,
        Math.floor(maxDurationMs * PHASE_A_FLOOR_WALL_CLOCK_SHARE),
      ),
    )
  }
  return PHASE_A_FLOOR_MAX_WALL_CLOCK_MS
}

export function resolveRunTenantId(
  storage: Store,
  run: Pick<Run, 'id' | 'projectId'>,
): string | null {
  try {
    const t = storage.getRunTenant(run.id)
    return t && t !== 'default' ? t : null
  } catch {
    try {
      const pt = storage.project(run.projectId).tenantId
      return pt && pt !== 'default' ? pt : null
    } catch {
      return null
    }
  }
}

export function pauseRunsForKillSwitch(
  storage: Store,
  state: { tenantId: string | null; reason: string | null },
  safeEvent: (
    runId: string,
    kind: string,
    message: string,
    detail?: Record<string, unknown>,
  ) => void,
  onDispose: (runId: string) => void,
): void {
  try {
    for (const run of storage.runnable()) {
      const tenantId = resolveRunTenantId(storage, run)
      if (state.tenantId !== null && tenantId !== state.tenantId) continue
      try {
        storage.updateRun(run.id, { status: 'paused' })
        safeEvent(
          run.id,
          'run.kill_switch_paused',
          'Run paused because emergency kill switch tripped.',
          {
            tenantId,
            reason: state.reason,
          },
        )
      } catch {
        /* run may be gone or store closing */
      }
      onDispose(run.id)
    }
  } catch {
    /* store may be closed */
  }
}

/** Roll back a verification/retest worker claim when `RunActor.spawn()` rejects (`R2-H-17`). */
export function rollbackRejectedWorkerSpawn(
  storage: Store,
  claimed: Pick<Assignment, 'id' | 'lease'>,
): void {
  try {
    storage.transaction(
      () => {
        const cur = storage.worker(claimed.id)
        if (cur.status === 'running' && cur.lease === claimed.lease) {
          storage.updateWorker(claimed.id, {
            status: 'queued',
            lease: null,
            leaseExpiresAt: null,
          })
        }
      },
      { behavior: 'immediate' },
    )
  } catch {
    /* store or run may already be gone */
  }
}

export function isExecutionRunTrackedActive(
  runId: string,
  checks: TrackedActiveRunChecks,
): boolean {
  const timedOut = checks.timedOutActors.get(runId)
  if (timedOut) {
    if (timedOut.activeTaskCount > 0) return true
    checks.timedOutActors.delete(runId)
  }
  if (
    checks.disposingRuns.has(runId) ||
    (checks.actors.get(runId)?.activeTaskCount ?? 0) > 0 ||
    (checks.runtime.getRunContext(runId)?.activeTaskCount ?? 0) > 0 ||
    checks.coordinator.has(runId) ||
    checks.threatModeling.has(runId) ||
    checks.runAuthInFlight.has(runId) ||
    checks.oobDrain.isFinalizing(runId)
  ) {
    return true
  }
  for (const job of checks.active.values()) {
    if (job.assignment.runId === runId) return true
  }
  return false
}

/**
 * Build canonical `ApprovalRequestFacts` once for worker-path Tier-3 approval evaluations (`R3-03`)
 * using the exact same `classifyRequestMutation` + `computeHostApprovalRiskFloor` primitives as
 * `RequestAdmissionEngine`.
 */
export function buildWorkerApprovalRequestFacts(
  run: Pick<Run, 'environmentMode'>,
  input: {
    origin: CanonicalOrigin
    method: string
    pathAndQuery: string
    personaHandle?: string | null
    bodyPreview?: string | null
    headers?: Record<string, string>
    hasMultipart?: boolean
    isRceProof?: boolean
    isRaceBurst?: boolean
    hasCompressedBody?: boolean
    confirmedGraphqlEndpoints?: readonly string[]
  },
): ApprovalRequestFacts {
  const classification = classifyRequestMutation({
    origin: input.origin,
    method: input.method,
    pathAndQuery: input.pathAndQuery,
    body: input.bodyPreview ?? null,
    headers: input.headers,
    ...(input.confirmedGraphqlEndpoints !== undefined
      ? { confirmedGraphqlEndpoints: input.confirmedGraphqlEndpoints }
      : {}),
  })
  const hasMultipart = Boolean(input.hasMultipart || classification.hasMultipart)
  const hasCompressedBody = Boolean(input.hasCompressedBody || classification.hasCompressedBody)
  const hostFloor = computeHostApprovalRiskFloor({
    method: input.method,
    pathAndQuery: input.pathAndQuery,
    personaHandle: input.personaHandle ?? null,
    bodyPreview: input.bodyPreview ?? null,
    headers: input.headers,
    hasMultipart,
    isRceProof: Boolean(input.isRceProof),
    isRaceBurst: Boolean(input.isRaceBurst),
    hasCompressedBody,
    hasMethodOverride: classification.hasMethodOverride,
    isStructuralMutation: classification.isStructuralMutation,
    mutationKind: classification.kind,
  })
  return buildApprovalRequestFacts({
    origin: input.origin,
    method: input.method,
    effectiveMethod: classification.effectiveMethod,
    pathAndQuery: input.pathAndQuery,
    personaHandle: input.personaHandle ?? null,
    bodyPreview: input.bodyPreview ?? null,
    headers: input.headers,
    hasMultipart,
    isRceProof: Boolean(input.isRceProof),
    isRaceBurst: Boolean(input.isRaceBurst),
    hasCompressedBody,
    hasMethodOverride: classification.hasMethodOverride,
    isStructuralMutation: classification.isStructuralMutation,
    mutationKind: classification.kind,
    hostFloor,
    environmentMode: run.environmentMode ?? null,
    ...(input.confirmedGraphqlEndpoints !== undefined
      ? { confirmedGraphqlEndpoints: input.confirmedGraphqlEndpoints }
      : {}),
  })
}

/**
 * Attribute persisted automatic approval decisions honestly (`R3-03`): preserve the Judge /
 * policy / environment / rule actor instead of hard-coding `'auto-review:judge'` on denials
 * or overrides.
 */
export function resolveAutoApprovalDecidedBy(
  evaluation: Pick<Tier3ApprovalEvaluation, 'decidedBy' | 'failSafe' | 'hostFloor'>,
): Exclude<ApprovalDecidedBy, 'operator'> {
  if (evaluation.decidedBy !== 'operator') return evaluation.decidedBy
  return evaluation.failSafe || (evaluation.hostFloor && evaluation.hostFloor !== 'low')
    ? 'auto-review:policy'
    : 'auto-review:rule'
}
