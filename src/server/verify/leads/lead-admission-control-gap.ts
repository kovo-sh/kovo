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
import { changesAuthorityOn } from '../policy-corroboration/authority-gain.ts'
import { counterpartyWitnessOf } from '../policy-corroboration/counterparty-witness.ts'
import { credentialTakeoverEffectOf } from '../policy-corroboration/credential-takeover-effect.ts'
import { dbRowEffectOf } from '../policy-corroboration/db-row-effect.ts'
import { mintedReachEffectOf } from '../policy-corroboration/minted-reach-effect.ts'
import { opaqueMintCarrierOf } from '../policy-corroboration/opaque-mint-carrier.ts'
import { attestedDeletionOf } from '../policy-corroboration/probe-reachability.ts'
import { anchorAddressingOf } from '../policy-corroboration/prober-recipient.ts'
import { carriesCounterpartyMint, readbackDeltaOf } from '../policy-corroboration/readback-delta.ts'
import { isAttemptDefect } from './reject-lattice.ts'
import { factScopeOf } from '../policy-corroboration/verdict-facts-shared.ts'
import {
  decodedRequestOf,
  leafCarries,
  mintsOf,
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
  /** The probe's own write moved the state a before / after readback, or the capsule's own DB bracket, shows. */
  | { readonly kind: 'state_delta' }
  /** The served body carries a host mint another principal owns, which the probe never sent. */
  | { readonly kind: 'counterparty_mint' }
  /** The served read carries no host mint, and another recorded exchange attests whose data it is. */
  | { readonly kind: 'counterparty_witness' }
  /** The write moved a principal's access to one same request (`AuthorityChange`); the run's record settles it at the review. */
  | { readonly kind: 'authority_gain' }
  /** A fresh session signed in to another principal's account with what the probe wrote. */
  | { readonly kind: 'credential_takeover' }
  /** The credential the probe's answer issued opened another principal's data in a later read. */
  | { readonly kind: 'minted_credential_reach' }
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

/**
 * What attests that the served answer is another principal's data, unless its owner addressed the object to the prober. A
 * body whose only host mints are the actor's own is the actor's own object, whatever another exchange was served.
 */
function disclosureOf(
  s: KernelInputSnapshotV1,
  probe: KisFact,
): 'counterparty_mint' | 'counterparty_witness' | null {
  if (!outcomeIsOk(foldStatus(probe.status)) || carriesBrokerCutMark(probe.responseHeaders))
    return null
  if (isAddressedToProber(s, probe)) return null
  const projected = responseLeavesOf(probe)
  const leaves = projected.kind === 'json' || projected.kind === 'markup' ? projected.leaves : null
  if (leaves !== null && carriesCounterpartyMint(s, probe, leaves)) return 'counterparty_mint'
  if (opaqueMintCarrierOf(s, probe) !== null) return 'counterparty_mint'
  const isOwn =
    leaves !== null &&
    [...mintsOf(s, probe)].some(([mint, custody]) => custody === 'own' && leafCarries(leaves, mint))
  // The answer of a write is an acknowledgement: only a read rests on whose data it shows.
  if (isOwn || !decodedRequestOf(probe).isReadOperation) return null
  return counterpartyWitnessOf(s, probe) === null ? null : 'counterparty_witness'
}

export function controlGapEffectOf(s: KernelInputSnapshotV1, probe: KisFact): ControlGapEffect {
  if (attestedDeletionOf(s, probe) !== null) return { kind: 'state_delta' }
  if (mayHaveLandedWrite(outcomeExchangeOf(probe))) {
    // The bracket shows a changed row itself, whatever the verb; a readback speaks of a write alone.
    if (dbRowEffectOf(s)?.probeExchangeId === probe.exchangeId) return { kind: 'state_delta' }
    const isWrite = !decodedRequestOf(probe).isReadOperation
    if (
      isWrite &&
      (readbackDeltaOf(s, probe) !== null || anonymousWriteEffectOf(s, probe) !== null)
    )
      return { kind: 'state_delta' }
  }
  const disclosed = disclosureOf(s, probe)
  if (disclosed !== null) return { kind: disclosed }
  if (credentialTakeoverEffectOf(s, probe) !== null) return { kind: 'credential_takeover' }
  if (mintedReachEffectOf(s, probe) !== null) return { kind: 'minted_credential_reach' }
  return changesAuthorityOn(s, probe) ? { kind: 'authority_gain' } : { kind: 'none' }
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
    case 'counterparty_witness':
    case 'authority_gain':
    case 'credential_takeover':
    case 'minted_credential_reach':
      return 'control_gap'
    case 'none':
      return cls
    default:
      return assertNever(effect, 'ControlGapEffect')
  }
}
