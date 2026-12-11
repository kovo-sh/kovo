/**
 * Dispatch planning primitives for the exec scheduler (split out of `exec-dispatch.ts`, which
 * re-exports every public name here): dependency/origin blocking, dispatchable-step selection, and
 * the circuit-breaker policy.
 */
import { isTerminalStepStatus, stepBlocksDependent } from '../../../step-status.ts'
import type { DispatchFunnelStep } from './exec-dispatch-types.ts'

/**
 * Single authoritative predicate (`R4-H-12`): true when every declared origin of `step` is
 * unavailable (origin-quarantined and/or circuit-open). Shared across `permanentlyBlockedStepIds`,
 * `dispatchableReadySteps`, and `reconcileUnavailableOriginSteps`.
 */
export function isStepOriginUnavailable(
  step: { sourceOrigins?: readonly string[]; origins?: readonly string[] },
  unavailableOrigins?: ReadonlySet<string>,
): boolean {
  if (!unavailableOrigins || unavailableOrigins.size === 0) return false
  const raw = Array.isArray(step.sourceOrigins)
    ? step.sourceOrigins
    : Array.isArray(step.origins)
      ? step.origins
      : []
  const origins = raw.map(o => o.trim()).filter(Boolean)
  return origins.length > 0 && origins.every(origin => unavailableOrigins.has(origin))
}

/**
 * Pending steps whose declared dependencies can never resolve: a step dependency that is missing,
 * has a terminal non-satisfying status per `STEP_STATUS` (or transitively depends on one), targets
 * exclusively unavailable (quarantined / circuit-open) origins, forms a dependency cycle with no
 * resolvable root, or (when the fact set is supplied) cites a fact id that does not exist.
 */
export function permanentlyBlockedStepIds(
  steps: readonly DispatchFunnelStep[],
  knownFactIds?: ReadonlySet<string>,
  unavailableOrigins?: ReadonlySet<string>,
): string[] {
  const byId = new Map(steps.map(step => [step.id, step]))
  const unavailableStepIds = new Set<string>()
  if (unavailableOrigins && unavailableOrigins.size > 0) {
    for (const step of steps) {
      if (
        step.status !== 'running' &&
        !isTerminalStepStatus(step.status) &&
        isStepOriginUnavailable(step, unavailableOrigins)
      ) {
        unavailableStepIds.add(step.id)
      }
    }
  }
  const blockedSet = new Set<string>()
  let changed = true
  while (changed) {
    changed = false
    for (const step of steps) {
      if (step.status !== 'pending' || blockedSet.has(step.id)) continue
      if (unavailableStepIds.has(step.id)) {
        blockedSet.add(step.id)
        changed = true
        continue
      }
      const deadStepDep = (step.dependsOnStepIds ?? []).some(id => {
        if (blockedSet.has(id) || unavailableStepIds.has(id)) return true
        const dep = byId.get(id)
        return !dep || stepBlocksDependent(dep.status)
      })
      const missingFactDep = knownFactIds
        ? (step.dependsOnFactIds ?? []).some(id => !knownFactIds.has(id))
        : false
      if (deadStepDep || missingFactDep) {
        blockedSet.add(step.id)
        changed = true
      }
    }
  }
  // Detect genuine dependency cycles among remaining pending steps (e.g. A -> B -> A with no
  // resolvable root). Acyclic chains rooted at a `pending` (deps=[]), `ready`, `running`, or
  // `complete` step remain resolvable and are NOT marked blocked.
  const resolvable = new Set<string>()
  for (const step of steps) {
    if (blockedSet.has(step.id) || unavailableStepIds.has(step.id)) continue
    if (step.status === 'ready' || step.status === 'running' || step.status === 'complete') {
      resolvable.add(step.id)
    } else if (step.status === 'pending' && (step.dependsOnStepIds ?? []).length === 0) {
      resolvable.add(step.id)
    }
  }
  let resolvedMore = true
  while (resolvedMore) {
    resolvedMore = false
    for (const step of steps) {
      if (step.status !== 'pending' || blockedSet.has(step.id) || resolvable.has(step.id)) continue
      const deps = step.dependsOnStepIds ?? []
      if (deps.length > 0 && deps.every(id => resolvable.has(id))) {
        resolvable.add(step.id)
        resolvedMore = true
      }
    }
  }
  for (const step of steps) {
    if (step.status === 'pending' && !blockedSet.has(step.id) && !resolvable.has(step.id)) {
      blockedSet.add(step.id)
    }
  }
  return steps.filter(step => blockedSet.has(step.id)).map(step => step.id)
}

/** Steps the scheduler could still dispatch: `ready`, plus `pending` with satisfiable deps.
 *  All terminal statuses (derived from `STEP_STATUS`), any step whose origins are all unavailable
 *  (quarantined / circuit-open), and any pending step whose dependency is terminal non-satisfying
 *  (directly or transitively) are excluded. */
export function dispatchableReadySteps<T extends DispatchFunnelStep>(
  steps: readonly T[],
  knownFactIds?: ReadonlySet<string>,
  unavailableOrigins?: ReadonlySet<string>,
): T[] {
  const blocked = new Set(permanentlyBlockedStepIds(steps, knownFactIds, unavailableOrigins))
  return steps.filter(
    step =>
      !isTerminalStepStatus(step.status) &&
      !isStepOriginUnavailable(step, unavailableOrigins) &&
      (step.status === 'ready' || (step.status === 'pending' && !blocked.has(step.id))),
  )
}

/**
 * Breaker policy: a route-scoped 5xx cooldown is evidence (often the target's own response to an
 * approved probe) and must never block traffic or pause a run; only an origin-wide trip does.
 */
export function circuitBreakAction(input: {
  originWide: boolean
  approvedOrigins: readonly string[]
  trippedOrigin: string
  /** Predicate over the *other* approved origins (true when that origin's circuit is also open). */
  isOpen?: (origin: string) => boolean
}): 'continue' | 'block_origin' | 'pause_run' {
  if (!input.originWide) return 'continue'
  const others = input.approvedOrigins.filter(origin => origin !== input.trippedOrigin)
  const allTripped = others.length === 0 || others.every(origin => input.isOpen?.(origin) ?? false)
  return allTripped ? 'pause_run' : 'block_origin'
}
