/**
 * The `control_gap` admit class: a kernel-rejected attempt that lacks only a control the prover never sent (an anonymous
 * request, a privileged baseline, a before-read) or got its own choreography wrong (`missing_exchange`), whose effect the host sealed all the same. The missing control keeps it
 * out of Tier 1; the sealed effect is what a blind reviewer argues (Tier 2, advisory).
 *
 * Only an access-control claim on state is promoted: a changed row or a disclosed mint says nothing about whether an
 * input reached a sink or another site's page drove the browser. An attempt with no sealed effect stays a hard drop. What
 * counts as one is settled in one place, for this class and the review alike (`admissibleLiveEffectOf`). A write that was only
 * accepted is not enough here: with a control missing and no change observed, nothing the record shows outweighs the rejection.
 */
import { isLeadAdmitClass, type LeadRejectClass } from '../../../lead.ts'
import { isWitnessedEffect } from '../policy-corroboration/accepted-write.ts'
import { admissibleLiveEffectOf } from '../policy-corroboration/thin-wire-effect.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { isAttemptDefect } from './reject-lattice.ts'

/**
 * The class a rejected attempt is selected under: its own, or `control_gap` when only a control, a host input or a
 * conclusive answer was missing (`flash_suppliable`, `glue`, `inconclusive`), or the code names a defect of the attempt
 * itself (`isAttemptDefect`). A code that shows the target safe or the actor entitled, or a tainted capsule, never is.
 */
export function selectionClassOf(
  s: KernelInputSnapshotV1,
  probe: KisFact,
  cls: LeadRejectClass,
  code: string,
): LeadRejectClass {
  if (isLeadAdmitClass(cls) || !isAttemptDefect(cls, code)) return cls
  const effect = admissibleLiveEffectOf(s, probe)
  return effect !== null && isWitnessedEffect(effect) ? 'control_gap' : cls
}
