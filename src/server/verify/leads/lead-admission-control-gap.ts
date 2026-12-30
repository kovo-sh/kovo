/**
 * The `control_gap` admit class: a kernel-rejected attempt that lacks only a control the prover never sent (an anonymous
 * request, a privileged baseline, a before-read) or got its own choreography wrong (`missing_exchange`), whose effect the host sealed all the same. The missing control keeps it
 * out of Tier 1; the sealed effect is what a blind reviewer argues (Tier 2, advisory).
 *
 * Only an access-control claim on state is promoted: a changed row or a disclosed mint says nothing about whether an
 * input reached a sink or another site's page drove the browser (`routeEffectPlaneOf`). An attempt with no sealed effect stays a hard drop.
 */
import { isLeadAdmitClass, type LeadRejectClass } from '../../../lead.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import { routeEffectPlaneOf } from '../coding-prove/prove-oracle-routing.ts'
import { mayHaveLandedWrite } from '../coding-prove/support/wire-reading.ts'
import { anonymousWriteEffectOf } from '../policy-corroboration/anonymous-write-effect.ts'
import { opensAuthorityOn } from '../policy-corroboration/authority-gain.ts'
import { opaqueMintCarrierOf } from '../policy-corroboration/opaque-mint-carrier.ts'
import { anchorAddressingOf } from '../policy-corroboration/prober-recipient.ts'
import { carriesCounterpartyMint, readbackDeltaOf } from '../policy-corroboration/readback-delta.ts'
import { isAttemptDefect } from './reject-lattice.ts'
import { factScopeOf } from '../policy-corroboration/verdict-facts-shared.ts'
import {
  decodedRequestOf,
  outcomeExchangeOf,
  responseLeavesOf,
} from '../policy-corroboration/wire-facts.ts'
import {
  kisOracleIdentityOf,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../replay/kernel-input-snapshot.ts'

/** What the host sealed about the probe's effect, whatever control the attempt lacks. */
export type ControlGapEffect =
  /** The probe's own write moved the state a before / after readback shows. */
  | { readonly kind: 'state_delta' }
  /** The served body carries a host mint another principal owns, which the probe never sent. */
  | { readonly kind: 'counterparty_mint' }
  /** A principal refused before the write was served the same read after it; the run's record settles it at the review. */
  | { readonly kind: 'authority_gain' }
  | { readonly kind: 'none' }

/**
 * The owner's anchor write settles that the object was addressed to the prober. A serial match may be a count, so it
 * settles nothing and stays the reviewer's question.
 */
function isAddressedToProber(s: KernelInputSnapshotV1, probe: KisFact): boolean {
  const addressing = anchorAddressingOf(s, probe)
  switch (addressing.kind) {
    case 'addressed':
      return true
    case 'ambiguous_serial':
    case 'unaddressed':
      return false
    default:
      return assertNever(addressing, 'AnchorAddressing')
  }
}

/** The probe's response discloses another principal's host mint, in an object its owner did not address to the prober. */
function disclosesCounterpartyMint(s: KernelInputSnapshotV1, probe: KisFact): boolean {
  if (!outcomeIsOk(foldStatus(probe.status)) || carriesBrokerCutMark(probe.responseHeaders))
    return false
  const projected = responseLeavesOf(probe)
  const isDecoded = projected.kind === 'json' || projected.kind === 'markup'
  const carries =
    (isDecoded && carriesCounterpartyMint(s, probe, projected.leaves)) ||
    opaqueMintCarrierOf(s, probe) !== null
  return carries && !isAddressedToProber(s, probe)
}

export function controlGapEffectOf(s: KernelInputSnapshotV1, probe: KisFact): ControlGapEffect {
  const isLandedWrite =
    !decodedRequestOf(probe).isReadOperation && mayHaveLandedWrite(outcomeExchangeOf(probe))
  const isStateChanged = (): boolean =>
    readbackDeltaOf(s, probe) !== null || anonymousWriteEffectOf(s, probe) !== null
  if (isLandedWrite && isStateChanged()) return { kind: 'state_delta' }
  if (disclosesCounterpartyMint(s, probe)) return { kind: 'counterparty_mint' }
  return opensAuthorityOn(s, probe) ? { kind: 'authority_gain' } : { kind: 'none' }
}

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
  const oracle = kisOracleIdentityOf(s)
  if (factScopeOf(oracle) !== 'access_control' || routeEffectPlaneOf(oracle) !== 'state') return cls
  const effect = controlGapEffectOf(s, probe)
  switch (effect.kind) {
    case 'state_delta':
    case 'counterparty_mint':
    case 'authority_gain':
      return 'control_gap'
    case 'none':
      return cls
    default:
      return assertNever(effect, 'ControlGapEffect')
  }
}
