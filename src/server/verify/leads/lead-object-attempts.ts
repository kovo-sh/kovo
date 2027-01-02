/**
 * Which attempts on one probed object witness its lead (`lead-admission.ts`). The first one kept may have run on a polluted
 * fork or sealed no effect, so a retry counts when it shows what no kept attempt does: the object in another state, or an
 * effect where the kept attempts of its own state sealed none, or only an accepted write that no record shows
 * landed. The review reads them all and picks the one it argues; one
 * vetoed witness still vetoes the lead.
 */
import { isLeadAdmitClass, type LeadRejectClass } from '../../../lead.ts'
import {
  sameUniverse,
  stateUniverseOf,
  type StateUniverse,
} from '../policy-corroboration/fork-universe-scope.ts'
import { isWitnessedEffect } from '../policy-corroboration/accepted-write.ts'
import { admissibleLiveEffectOf } from '../policy-corroboration/thin-wire-effect.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'

/** What an attempt seals, the weakest first: nothing, a write that was only accepted, or an effect the record shows. */
const SEALED_STRENGTHS = ['none', 'accepted', 'witnessed'] as const
type SealedStrength = (typeof SEALED_STRENGTHS)[number]

/** What one attempt shows of its object, whatever it was rejected for. */
export interface ObjectAttempt {
  readonly probeExchangeId: string
  readonly universe: StateUniverse
  /**
   * The capsule seals an effect of the probe (`admissibleLiveEffectOf`). It is evidence for an access-control claim alone, and
   * is not computed for a class that opens no lead.
   */
  readonly seals: SealedStrength
}

function sealedStrengthOf(
  s: KernelInputSnapshotV1,
  probe: KisFact,
  cls: LeadRejectClass,
): SealedStrength {
  const effect = isLeadAdmitClass(cls) ? admissibleLiveEffectOf(s, probe) : null
  if (effect === null) return 'none'
  return isWitnessedEffect(effect) ? 'witnessed' : 'accepted'
}

export const objectAttemptOf = (
  s: KernelInputSnapshotV1,
  probe: KisFact,
  cls: LeadRejectClass,
): ObjectAttempt => ({
  probeExchangeId: probe.exchangeId,
  universe: stateUniverseOf(probe),
  seals: sealedStrengthOf(s, probe, cls),
})

/** Whether `next` shows something of the object that no attempt already `kept` on it does. */
export function addsWitness(kept: readonly ObjectAttempt[], next: ObjectAttempt): boolean {
  if (kept.some(k => k.probeExchangeId === next.probeExchangeId)) return false
  const beside = kept.filter(k => sameUniverse(k.universe, next.universe))
  const strength = ({ seals }: ObjectAttempt): number => SEALED_STRENGTHS.indexOf(seals)
  return beside.every(k => strength(next) > strength(k))
}
