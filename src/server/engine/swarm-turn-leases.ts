/**
 * C29 W0A universal finite work-class turn leases (replace the CRUD-only unit turn cap and the open-ended hunter lease).
 * Every claimed unit resolves ONE finite lease from its work class (`SWARM_WORK_CLASS_LEASES`):
 *
 *   - one progress-gated `+progressRenewalTurns` renewal, granted on the first kernel confirmation (never a second
 *     time);
 *   - a unit-wide circuit breaker after `maxConsecutiveNonConfirmingVerify` non-confirming verdicts in a row;
 *   - the active-hunter wind-down preemption signal once the run window reaches `SWARM_HUNTER_WIND_DOWN_RUN_FRACTION`.
 *
 * Pure state transitions over host-observed events (never a model claim). Never silent: the worker lease gate
 * (`swarm-worker-lease.ts`) emits every yield as `swarm.worker.lease_yielded` (a registered seam counter).
 */
import {
  SWARM_FAIR_SCHEDULING_BUDGETS,
  SWARM_WORK_CLASS_LEASES,
} from '../core/budgets/run-safety-budgets-swarm.ts'
import { isHypothesisUnitModule, SWARM_PROTOCOL_UNIT_PREFIX } from './swarm-blackboard.ts'
import { SWARM_LANE_UNIT_PREFIXES } from './swarm-lane-scheduler.ts'

export type SwarmWorkClass =
  | 'hypHighSpt'
  | 'hyp'
  | 'bp'
  | 'scout'
  | 'autorize'
  | 'proto'
  | 'rest'
  | 'siblingSweep'

/** Structural view of a claimed unit / worker (`SwarmWorkUnit` + `SwarmWorkerRole`). */
export interface LeaseUnit {
  readonly module?: string
  readonly role?: 'scout' | 'hunter' | 'sibling_sweep'
  readonly structuralPriorityTier?: number
}

export interface WorkClassLease {
  readonly workClass: SwarmWorkClass
  readonly baseTurns: number
  readonly renewalTurns: number
  /** `baseTurns + renewalTurns`: the finite ceiling even after the single renewal. */
  readonly maxTurns: number
  readonly maxConsecutiveNonConfirmingVerify: number
}

/** Work class of a unit: worker role first, then module kind (crawled-space `hyp/*` at the high-priority SPT split). */
export function swarmWorkClassOf(unit: LeaseUnit): SwarmWorkClass {
  if (unit.role === 'scout') return 'scout'
  if (unit.role === 'sibling_sweep') return 'siblingSweep'
  const module = unit.module ?? ''
  if (isHypothesisUnitModule(module)) {
    const spt = unit.structuralPriorityTier ?? 0
    return spt >= SWARM_FAIR_SCHEDULING_BUDGETS.highPriorityHypMinSpt ? 'hypHighSpt' : 'hyp'
  }
  if (module.startsWith(SWARM_LANE_UNIT_PREFIXES.blueprint)) return 'bp'
  if (module.startsWith(SWARM_LANE_UNIT_PREFIXES.autorize)) return 'autorize'
  return module.startsWith(SWARM_PROTOCOL_UNIT_PREFIX) ? 'proto' : 'rest'
}

/** Finite lease of one unit (see `SWARM_WORK_CLASS_LEASES`). Pure. */
export function resolveWorkClassLease(unit: LeaseUnit): WorkClassLease {
  const b = SWARM_WORK_CLASS_LEASES
  const workClass = swarmWorkClassOf(unit)
  const baseTurns = b[workClass]
  return {
    workClass,
    baseTurns,
    renewalTurns: b.progressRenewalTurns,
    maxTurns: baseTurns + b.progressRenewalTurns,
    maxConsecutiveNonConfirmingVerify: b.maxConsecutiveNonConfirmingVerify,
  }
}

/** One brief line telling the hunter its finite lease (rendered into host-authored unit briefs). */
export const renderWorkClassLeaseLine = (lease: WorkClassLease): string =>
  `Turn lease: ${lease.baseTurns} turns (${lease.workClass}); +${lease.renewalTurns} once on a kernel confirmation; ` +
  `${lease.maxConsecutiveNonConfirmingVerify} non-confirming verify_finding verdicts in a row end the unit.`

export type TurnLeaseYieldReason = 'lease_exhausted' | 'non_confirming_verify_breaker' | 'wind_down'
