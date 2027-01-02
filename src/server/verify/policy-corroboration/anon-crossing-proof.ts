/**
 * What shows that an anonymous probe of an access-control question crossed a boundary, and did not just use an open door.
 * The lead selector (`lead-admission.ts`) admits such a probe on any arm; the thin wire (`thin-wire-effect.ts`) and the
 * selector alike read a {@link TokenGatedCrossing} to tell the probe's own `2xx` from a public answer.
 *
 * An anonymous `2xx` marks its object public, and the probe's own answer is one. That reading is wrong only where the same
 * operation refused an anonymous request without what the probe presented: the value it presented opened the operation. Or
 * it refused, just before the probe, the same request naming nobody where the probe named the owner, or made a new empty
 * record for it (`decoy-selector-control.ts`). So the exemption covers the probe and that decoy alone: any other anonymous
 * serve still shows a public object.
 * Pure over the sealed facts; any doubt is `null`.
 */
import type { MissingAuthenticationRejectCode } from '../../kernel/causal/anon-create-entitlement.ts'
import type { NamedSecret } from '../../redact.ts'
import { reachedPersonaOf } from '../../core/ports/sealed-effect-witness.ts'
import { routeEffectPlaneOf } from '../coding-prove/prove-oracle-routing.ts'
import { isKernelJudged } from '../leads/lead-refutation.ts'
import {
  kisOracleIdentityOf,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../replay/kernel-input-snapshot.ts'
import { guardedDisclosureOf, guardedHandleDecoyOf } from './anonymous-read-corroboration.ts'
import { credentialTakeoverEffectOf } from './credential-takeover-effect.ts'
import { dbInsertEffectOf } from './db-insert-effect.ts'
import { decoyBaselineOf, type DecoyBaseline } from './decoy-selector-control.ts'
import { presentedCredentialCrossingOf } from './gated-credential.ts'
import { issuedHandleReachOf } from './issued-handle-reach.ts'
import { mintedReachEffectOf } from './minted-reach-effect.ts'
import { factScopeOf } from './verdict-facts-shared.ts'
import {
  anonymousServesOf,
  bareRefusalOf,
  isAnonymousKisFact,
  probedObjectServedAnonymously,
  publicServeRefutes,
} from './wire-facts.ts'

/**
 * A sealed effect on another principal, beside the anonymous request the operation answered without the probe's value:
 * `bareRefusalId` was refused, or answered with a new empty record (`DecoyBaseline`).
 */
export type TokenGatedCrossing = {
  readonly kind: 'credential_takeover' | 'minted_credential_reach'
  readonly bareRefusalId: string
}

export type AnonCrossingProof =
  | TokenGatedCrossing
  /**
   * The credential-free write changed what a signed-in principal reads: two of that principal's reads show it
   * (`anonymousWriteEffectOf`), or the host read the new row in the database itself (`dbInsertEffectOf`).
   */
  | { readonly kind: 'anonymous_write_effect' }
  /**
   * A request that is no read answered with an owner's data once it named that owner: `bareRefusalId` named nobody and was
   * refused or given a new empty record, and the same data is kept back from a read (`guardedDisclosureOf`).
   */
  | { readonly kind: 'decoy_gated_disclosure'; readonly bareRefusalId: string }
  /** A sealed refusal shows that the disclosed object is kept back (`objectExposureOf`). */
  | { readonly kind: 'withheld_object_exposure' }
  /** An exported file passed every wire check but the one only the source can answer. */
  | { readonly kind: 'export_left_to_source' }
  /** An anonymous create beside a guarded sibling, which nobody was seen to read back: only the source tells whether it is open on purpose. */
  | { readonly kind: 'create_left_to_source' }
  /**
   * One value it presented let it in, and nobody was handed that value: the same request was refused without it and with
   * another one (`gatedCredentialOf`). Whether the source ships the value is the reviewer's to show.
   */
  | { readonly kind: 'gated_credential' }
  /** It carried a credential nobody was issued, and the caller without one was refused the same object. */
  | { readonly kind: 'forged_credential' }
  /** The claim IS the anonymous serve, and the same object was denied to another anonymous request. */
  | { readonly kind: 'anon_denied_same_op' }

/** The token-gated crossing `probe` made, or `null`. A claim on a sink or on another site's page never rests on one. */
export function tokenGatedCrossingOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): TokenGatedCrossing | null {
  if (!isAnonymousKisFact(snapshot, probe)) return null
  const oracle = kisOracleIdentityOf(snapshot)
  if (factScopeOf(oracle) !== 'access_control' || routeEffectPlaneOf(oracle) !== 'state')
    return null
  // The takeover already rests on the refused write without the token, and on a refused wrong one.
  const takeover = credentialTakeoverEffectOf(snapshot, probe)
  if (takeover !== null)
    return { kind: 'credential_takeover', bareRefusalId: takeover.unauthWriteDeniedExchangeId }
  const reach = mintedReachEffectOf(snapshot, probe)
  const baseline =
    reach === null
      ? handleBaselineOf(snapshot, probe)
      : (bareRefusalOf(snapshot, probe) ??
        decoyBaselineOf(snapshot, probe, new Set([reachedPersonaOf(reach.counterparty)])))
  return baseline === null
    ? null
    : { kind: 'minted_credential_reach', bareRefusalId: baseline.exchangeId }
}

/**
 * The decoy beside a `request_handle` the probe was issued. The handle says nothing of who may ask for one
 * (`issued-handle-reach.ts`), so only a probe that named the owner, against a decoy that did not, crosses on it.
 */
function handleBaselineOf(snapshot: KernelInputSnapshotV1, probe: KisFact): DecoyBaseline | null {
  const reach = issuedHandleReachOf(snapshot, probe)
  const read = snapshot.facts.find(f => f.exchangeId === reach?.readExchangeId)
  return read === undefined ? null : guardedHandleDecoyOf(snapshot, probe, read)
}

/**
 * A credential-free export download the kernel judged on the wire and refused only because the wire cannot say whether
 * the file was meant to be public: its URL may be a secret link, no other tenant was there to be refused, or another
 * tenant may read the source record once signed in.
 */
const isExportLeftToSource = (s: KernelInputSnapshotV1): boolean =>
  isKernelJudged(s) &&
  s.causal?.family === 'exported_artifact_read' &&
  (s.failedStage === 'artifact_capability_url_unproven' ||
    s.failedStage === 'single_tenant_scope_unattested' ||
    s.failedStage === 'authenticated_shared_scope')

/** The kernel held every rule of an anonymous create but who may read what it made. */
const isCreateLeftToSource = (s: KernelInputSnapshotV1): boolean =>
  s.reasonCode === ('create_read_access_unproven' satisfies MissingAuthenticationRejectCode)

/** What the selector already read off the capsule for its other questions. */
interface SelectorReadings {
  readonly hasAnonymousWriteEffect: boolean
  readonly isWithheldElsewhere: boolean
  /** The anonymous requests on the probe's operation and path that were refused on authentication. */
  readonly anonymousRefusals: readonly KisFact[]
  /** Every value the run holds for its personas. */
  readonly secrets: readonly NamedSecret[]
}

/** What shows that the anonymous `probe` crossed a boundary; `null`: it is not anonymous, or nothing does. */
export function anonCrossingProofOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  read: SelectorReadings,
): AnonCrossingProof | null {
  if (!isAnonymousKisFact(snapshot, probe)) return null
  const gated = tokenGatedCrossingOf(snapshot, probe)
  if (gated !== null) return gated
  if (read.hasAnonymousWriteEffect || dbInsertEffectOf(snapshot, probe) !== null)
    return { kind: 'anonymous_write_effect' }
  if (read.isWithheldElsewhere) {
    const guarded = guardedDisclosureOf(snapshot, probe)
    return guarded === null
      ? { kind: 'withheld_object_exposure' }
      : { kind: 'decoy_gated_disclosure', bareRefusalId: guarded.decoy.exchangeId }
  }
  if (isExportLeftToSource(snapshot)) return { kind: 'export_left_to_source' }
  if (isCreateLeftToSource(snapshot)) return { kind: 'create_left_to_source' }
  const { anonymousRefusals, secrets } = read
  const credential = presentedCredentialCrossingOf(snapshot, probe, anonymousRefusals, secrets)
  if (credential !== null) return { kind: credential }
  return anonymousRefusals.length > 0 && !publicServeRefutes(snapshot)
    ? { kind: 'anon_denied_same_op' }
    : null
}

/**
 * The refusal behind a crossing that a presented value or a named owner gated: the probe's own serve is then no public one.
 * `null`: it counts like any other.
 */
export function bareRefusalIdOf(proof: AnonCrossingProof | null): string | null {
  return proof !== null && 'bareRefusalId' in proof ? proof.bareRefusalId : null
}

/** {@link probedObjectServedAnonymously}, unless the only anonymous serves are the probe's own token-gated crossing and its decoy. */
export function isPublicObjectOf(snapshot: KernelInputSnapshotV1, probe: KisFact): boolean {
  if (!probedObjectServedAnonymously(snapshot, probe)) return false
  const crossing = tokenGatedCrossingOf(snapshot, probe)
  return (
    crossing === null ||
    anonymousServesOf(snapshot, probe).some(
      f => f !== probe && f.exchangeId !== crossing.bareRefusalId,
    )
  )
}
