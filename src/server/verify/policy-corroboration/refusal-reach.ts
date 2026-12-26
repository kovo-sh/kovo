/** How far a thin-wire refusal or a kernel reject class reaches in the review intake (`unified-intake.ts`). */
import type { LeadAdmitClass } from '../../../lead.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { ThinWireRefusalReason } from './thin-wire-effect.ts'

/** Kernel reject classes the live wire could never settle: they are reviewed from source whatever the wire shows. */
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
    case 'anonymous_public_object':
    case 'db_sensor_confirmed_noop':
      return true
    // The effect proves nothing, but the source can still be read (Tier 3 only).
    case 'intervening_state_pollution':
    case 'probe_not_served':
    case 'own_object_disclosed':
    case 'wire_read_lacks_counterparty_data':
      return false
    default:
      return assertNever(reason, 'ThinWireRefusalReason')
  }
}

/**
 * Whether a refusal is a wire fact against the claim itself, so it also answers a board post asking the same question. Any
 * other refusal is a gap of this one attempt and leaves the post open.
 */
export function refutesOnWire(reason: ThinWireRefusalReason): boolean {
  switch (reason) {
    case 'anonymous_public_object':
    case 'db_sensor_confirmed_noop':
      return true
    case 'probe_unrecorded':
    case 'intervening_state_pollution':
    case 'probe_not_served':
    case 'own_object_disclosed':
    case 'wire_read_lacks_counterparty_data':
      return false
    default:
      return assertNever(reason, 'ThinWireRefusalReason')
  }
}
