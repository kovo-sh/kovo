/**
 * C101 M3: the `missing_authentication` causal family (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-regex,
 * zero-wordlist). A credential-free UPDATE or DELETE of an existing entity another principal owns, cited by host
 * exchange id over the round's complete raw ledger (`causal-request-sealer.ts` seals it and mints every arm).
 *
 * The adapter only resolves citations and builds ONE `authn` spec; every rule is the evaluator's
 * (`../anon-mutation-entitlement.ts`): the `anon_read_denied` control (credential-free AND outsider wire-`401`/`403`
 * denials of the owner's canonical read), the `existing_entity_anon_mutation` custody over the WHOLE sealed ledger
 * (the zero-owner-secret scan never reads a host-picked subset), and the owner-read effect: a 128-bit
 * `typed_state_delta` (`update`, `PUT` / `PATCH`) or a verified `twin_delete` (`delete`, `DELETE`). A create or append
 * has no cited form. The request is plain JSON data, so `kovo replay` hands the unchanged kernel the same request
 * (`verify/replay/kis-causal-capsule.ts`) and re-derives the same verdict.
 */
import type { RawFactExchangeInput } from '../../fact-graph/types.ts'
import type { CustodyArm, FactEvidenceProjection } from '../../support/typed-outcome.ts'
import type { AnonReadDeniedControl } from '../anon-mutation-entitlement.ts'
import type { HostDeltaMint } from '../delta-witness.ts'
import type { CodecPath } from '../entity-binding.ts'
import {
  evaluateCausalProof,
  type CausalEffect,
  type CausalProofEvaluation,
  type DimensionBoundedEffect,
} from '../evaluator.ts'
import type { PremiseHandoff } from '../premise-chain.ts'
import type { CitedDeltaRound } from './authz-causal-bridge-helpers.ts'

/** A host exchange id of the request's own ledger (the kernel resolves it to the arm it sealed). */
type ArmId = string

/** A typed state delta, every arm cited (structurally the sealer's `CitedTypedStateDelta`, which resolves it). */
export interface CitedAnonDelta {
  readonly kind: 'typed_state_delta'
  readonly create: ArmId
  readonly entityPath: CodecPath
  readonly fieldPath: CodecPath
  readonly hostMints: readonly HostDeltaMint[]
  readonly rounds: readonly CitedDeltaRound[]
  readonly otherWrites: readonly string[]
}
/** The owner-read witness of the anonymous write, every arm cited. */
export type CitedAnonMutation =
  | { readonly kind: 'update'; readonly delta: CitedAnonDelta }
  | {
      readonly kind: 'delete'
      readonly create: ArmId
      readonly entityPath: CodecPath
      readonly ownerBefore: ArmId
      readonly ownerAfter: ArmId
      readonly twinCreate: ArmId
      readonly twinAfter: ArmId
      readonly otherWrites: readonly string[]
    }

export interface MissingAuthnCausalRequest {
  readonly family: 'missing_authentication'
  /** Every host-recorded exchange of the round (the broker's complete origin record over the proof span). */
  readonly ledger: readonly RawFactExchangeInput[]
  readonly premises: readonly Extract<PremiseHandoff, { readonly kind: 'same_epoch_union' }>[]
  /** The credential-free served write. */
  readonly probe: ArmId
  readonly control: AnonReadDeniedControl<ArmId>
  readonly mutation: CitedAnonMutation
}

/** The sealer's id resolution (a cited id that is not a sealed ledger exchange unwinds to `arm_uncited`). */
export interface MissingAuthnCitation {
  readonly arm: (id: ArmId) => CustodyArm
  readonly ids: (ids: readonly string[]) => readonly string[]
  /** The sealer's one typed-delta resolution (shared with every other family citing a delta). */
  readonly delta: (
    d: CitedAnonDelta,
  ) => Extract<CausalEffect, { readonly kind: 'typed_state_delta' }>
}

function anonEffect(
  m: CitedAnonMutation,
  probe: CustodyArm,
  cite: MissingAuthnCitation,
): DimensionBoundedEffect {
  switch (m.kind) {
    case 'update':
      return cite.delta(m.delta)
    case 'delete':
      return {
        kind: 'twin_delete',
        create: cite.arm(m.create),
        entityPath: m.entityPath,
        ownerBefore: cite.arm(m.ownerBefore),
        write: probe,
        ownerAfter: cite.arm(m.ownerAfter),
        twinCreate: cite.arm(m.twinCreate),
        twinAfter: cite.arm(m.twinAfter),
        otherWrites: cite.ids(m.otherWrites),
      }
    default:
      return assertNever(m)
  }
}

/** Settles one `missing_authentication` request on its sealed projection (`ledger`: every sealed ledger arm). */
export function adaptMissingAuthn(
  req: MissingAuthnCausalRequest,
  p: FactEvidenceProjection,
  cite: MissingAuthnCitation,
  ledger: readonly CustodyArm[],
  premises: readonly PremiseHandoff[],
): CausalProofEvaluation {
  const probe = cite.arm(req.probe)
  const control = {
    kind: 'anon_read_denied',
    anonRead: cite.arm(req.control.anonRead),
    outsiderRead: cite.arm(req.control.outsiderRead),
  } as const
  return evaluateCausalProof<'authn'>(
    {
      claim: { dimension: 'authn', probe },
      control,
      entitlement: { kind: 'existing_entity_anon_mutation', ledger },
      effect: anonEffect(req.mutation, probe, cite),
      premises,
    },
    p,
  )
}

function assertNever(x: never): never {
  throw new TypeError(`unknown missing_authentication mutation ${JSON.stringify(x)}`)
}
