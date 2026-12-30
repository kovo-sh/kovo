/** How far a thin-wire refusal or a kernel reject class reaches in the review intake (`unified-intake.ts`). */
import type { LeadAdmitClass } from '../../../lead.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { ThinWireRefusalReason } from './thin-wire-effect.ts'

/** Kernel reject classes the live wire could never settle: without a live effect their leads are unwitnessed, never refused. */
export function wireCannotSettle(admitClass: LeadAdmitClass): boolean {
  switch (admitClass) {
    case 'safety_blocked_destructive':
    case 'unseedable_custody':
      return true
    case 'premise_gap':
    case 'taxonomy_unclassified':
    case 'structural_block':
    case 'control_gap':
      return false
    default:
      return assertNever(admitClass, 'LeadAdmitClass')
  }
}

/** Whether a refusal vetoes the lead for every review (else it only says that the wire shows no effect). */
export function vetoesEveryReview(reason: ThinWireRefusalReason): boolean {
  switch (reason) {
    case 'probe_unrecorded':
    // Never minted for an anonymous read whose object another operation refused (`isCorroboratedAnonymousRead`).
    case 'anonymous_public_object':
    case 'db_sensor_confirmed_noop':
      return true
    // The attempt proves nothing, for or against the claim.
    case 'intervening_state_pollution':
    case 'probe_not_served':
    case 'own_object_disclosed':
    case 'wire_read_lacks_counterparty_data':
      return false
    default:
      return assertNever(reason, 'ThinWireRefusalReason')
  }
}
