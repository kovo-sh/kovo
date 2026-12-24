/**
 * Tenancy negative-control obligation (`layer: verify`, pure): the tenancy family of the unified negative-control
 * planner (`prove-neg-control-planner.ts`): the pre-kernel host controls each tenancy settlement path brokers, in the
 * order the host sends them.
 */
import type { TenancyCanaryInput } from '../../../../kernel/index.ts'
import { isAnonExchange } from '../../../../kernel/support/tenant-identity.ts'
import { assertNever } from '../../../../run-status.ts'
import { anonReplayArm } from '../../auto-armer/families/auth-and-controls.ts'
import type { NegControlArm } from '../../prove-neg-control-planner.ts'
import type { RecordedProveExchange } from '../../prove-rejection-diagnostics.ts'
import type { SmallIntFkControlPremise } from '../../prove-secondary-fk-int-control.ts'
import type { OwnFkControlPremise } from '../../prove-secondary-fk-own-control.ts'
import type { SmallIntPathControlPremise } from '../../prove-tenancy-path-int-control.ts'

/** A tenancy settlement path's negative-control request (the facts its pre-kernel host controls are planned from). */
export type TenancyNegControlRequest =
  | {
      readonly family: 'tenancy_canary'
      readonly mode: TenancyCanaryInput['mode']
      readonly probe: RecordedProveExchange
      /** The owner object is a host-minted (or adopted) canary, not a no-mint baseline. */
      readonly victimMinted: boolean
      /** Host-minted plaintexts the same-object control keeps verbatim (owner id, the probe's mutation canary). */
      readonly keepSecrets: readonly string[]
    }
  | {
      readonly family: 'tenancy_unissued_id'
      readonly probe: RecordedProveExchange
      /** The owner's small-int id premise, path- or query-addressed (`smallIntPathControlPremiseOf`). */
      readonly premise: SmallIntPathControlPremise
    }
  | {
      readonly family: 'handle_squat'
      readonly probe: RecordedProveExchange
      readonly keepSecrets: readonly string[]
    }
  | {
      readonly family: 'secondary_fk'
      readonly probe: RecordedProveExchange
      readonly fkControl: SmallIntFkControlPremise
      /** pmr-ffcab819c9df: the `own_fk_differential` attach witness premise (sent after every other control). */
      readonly ownFkControl: OwnFkControlPremise
    }

/**
 * The tenancy family's planned controls, in host send order:
 *  - `tenancy_canary`: the same-object anonymous replay (pre-probe for `delete`, whose kernel judges the dispatch-time
 *    control; post-probe otherwise). A minted owner's credential-free anonymous read probe IS that request, so a
 *    byte-equal replay could only self-veto: none is planned;
 *  - `tenancy_unissued_id`: on a small-int id premise only, the authenticated prober's unissued-id replay
 *    (`prove-tenancy-path-int-control.ts`). Its settlement plans it after the owner readbacks: a write control an app
 *    answers `2xx` would otherwise land between `beforeRead` and `afterRead` as an intervening mutation;
 *  - `handle_squat`: the post-probe anonymous replay keeping the squat's minted secrets;
 *  - `secondary_fk`: the canary-blank post-probe anonymous replay, then the small-int unissued-id control (kernel leg
 *    c), which the int-control planner skips itself for a non-small-int premise, then the `own_fk_differential` attach
 *    witness (two own-FK writes + the `afterRead` replay), which counts and sends nothing on an unarmed premise.
 */
export function planTenancyNegControls(req: TenancyNegControlRequest): readonly NegControlArm[] {
  switch (req.family) {
    case 'tenancy_canary': {
      const { mode, probe } = req
      const anonRead =
        mode === 'read' && isAnonExchange(probe) && probe.credentialFingerprint === null
      if (req.victimMinted && anonRead) return []
      const placement = mode === 'delete' ? 'before_probe' : 'after_probe'
      return [anonReplayArm(probe, { placement, keepSecrets: req.keepSecrets })]
    }
    case 'tenancy_unissued_id': {
      const { probe, premise } = req
      if (premise.kind === 'none' || isAnonExchange(probe)) return []
      return [Object.freeze({ kind: 'small_int_path_unissued', probe, premise })]
    }
    case 'handle_squat':
      return [anonReplayArm(req.probe, { placement: 'after_probe', keepSecrets: req.keepSecrets })]
    case 'secondary_fk':
      return [
        anonReplayArm(req.probe, { placement: 'after_probe', keepSecrets: [] }),
        Object.freeze({ kind: 'small_int_fk_unissued', probe: req.probe, premise: req.fkControl }),
        Object.freeze({ kind: 'own_fk_differential', probe: req.probe, premise: req.ownFkControl }),
      ]
    default:
      return assertNever(req)
  }
}
