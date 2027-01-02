/**
 * C15 split of `src/server/run-actor.ts` — stateless per-run helpers extracted from `execution.ts`:
 * Phase A floor wall-clock sizing, tenant + kill-switch helpers, and tracked-active checks.
 * `run-actor.ts` re-exports every symbol here unchanged.
 */
import { redact } from '../redact.ts'
import type { Run, Store } from '../store.ts'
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

/** Who owns a run, or why the store could not say. A failed read is never "no tenant" (`tenantId: null`). */
type RunTenantLookup = { ok: true; tenantId: string | null } | { ok: false; reason: string }

export function resolveRunTenantId(storage: Store, run: Pick<Run, 'id'>): RunTenantLookup {
  try {
    const tenantId = storage.getRunTenant(run.id)
    return { ok: true, tenantId: tenantId && tenantId !== 'default' ? tenantId : null }
  } catch (error) {
    return { ok: false, reason: redact(error instanceof Error ? error.message : String(error)) }
  }
}

/** Pause every running run the tripped switch covers. A run whose tenant cannot be read counts as covered. */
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
      const tenant = resolveRunTenantId(storage, run)
      if (tenant.ok && state.tenantId !== null && tenant.tenantId !== state.tenantId) continue
      try {
        storage.setStatus(run, 'paused')
        safeEvent(
          run.id,
          'run.kill_switch_paused',
          'Run paused because emergency kill switch tripped.',
          {
            tenantId: tenant.ok ? tenant.tenantId : null,
            reason: state.reason,
            ...(tenant.ok ? {} : { tenantLookupError: tenant.reason }),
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
