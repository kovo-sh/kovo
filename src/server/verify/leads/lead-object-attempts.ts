/**
 * Which attempts on one probed object witness its lead (`lead-admission.ts`). The first one kept may have run on a polluted
 * fork or sealed no effect, so a retry counts when it shows what no kept attempt does: the object in another state, or an
 * effect where the kept attempts of its own state sealed none. The review reads them all and picks the one it argues; one
 * vetoed witness still vetoes the lead.
 */
import { isLeadAdmitClass, type LeadRejectClass } from '../../../lead.ts'
import {
  sameUniverse,
  stateUniverseOf,
  type StateUniverse,
} from '../policy-corroboration/fork-universe-scope.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { controlGapEffectOf } from './lead-admission-control-gap.ts'
import { isAccessControlCapsule } from './lead-refutation.ts'

/** What one attempt shows of its object, whatever it was rejected for. */
export interface ObjectAttempt {
  readonly probeExchangeId: string
  readonly universe: StateUniverse
  /**
   * The capsule seals an effect of the probe (`controlGapEffectOf`). It is evidence for an access-control claim alone, and
   * is not computed for a class that opens no lead.
   */
  readonly sealsEffect: boolean
}

export const objectAttemptOf = (
  s: KernelInputSnapshotV1,
  probe: KisFact,
  cls: LeadRejectClass,
): ObjectAttempt => ({
  probeExchangeId: probe.exchangeId,
  universe: stateUniverseOf(probe),
  sealsEffect:
    isLeadAdmitClass(cls) &&
    isAccessControlCapsule(s) &&
    controlGapEffectOf(s, probe).kind !== 'none',
})

/** Whether `next` shows something of the object that no attempt already `kept` on it does. */
export function addsWitness(kept: readonly ObjectAttempt[], next: ObjectAttempt): boolean {
  if (kept.some(k => k.probeExchangeId === next.probeExchangeId)) return false
  const beside = kept.filter(k => sameUniverse(k.universe, next.universe))
  return beside.length === 0 || (next.sealsEffect && !beside.some(k => k.sealsEffect))
}
