/**
 * C101 M3: the `missing_authentication` causal family (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-regex,
 * zero-wordlist). A credential-free UPDATE or DELETE of an existing entity another principal owns, cited by host
 * exchange id over the round's complete raw ledger (`causal-request-sealer.ts` seals it and mints every arm).
 *
 * The adapter only resolves citations and builds ONE `authn` spec; every rule is the evaluator's
 * (`../anon-mutation-entitlement.ts`): the `anon_read_denied` control (credential-free AND outsider wire-`401`/`403`
 * denials of the owner's canonical read), the `existing_entity_anon_mutation` custody over the WHOLE sealed ledger
 * (the zero-owner-secret scan never reads a host-picked subset), and the owner-read effect: a 128-bit
 * `typed_state_delta` (`update`, `PUT` / `PATCH`) or a verified `twin_delete` (`delete`, `DELETE`). KU-3: a create
 * (`create`) cites no owner-read effect: it settles only through the host's DB row-insert bracket
 * (`../db-row-insert-stage.ts`), its `control` the anonymous and outsider denials of the owner's readback. The request is
 * plain JSON data, so `kovo replay` hands the unchanged kernel the same request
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
import type { DbRowInsertBracket } from '../db-row-diff-types.ts'
import { dbRowInsertEvaluation, evaluateDbRowInsertStage } from '../db-row-insert-stage.ts'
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
  | {
      readonly kind: 'create'
      /** The authenticated served create of the probe's operation (the bracket's `authControl` arm). */
      readonly create: ArmId
      readonly bracket: DbRowInsertBracket
      /** The owner's served reads of one target: before `sWarm0`, and after `s4Persist` (`r_anon`, `r_auth`). */
      readonly ownerBefore: ArmId
      readonly ownerAfter: ArmId
      readonly ownerAuthAfter: ArmId
      /** A credential-free same-verb direct sibling refused, and its served wire-authenticated twin. */
      readonly siblingGuard: ArmId
      readonly siblingGuardServed: ArmId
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
  /** The cited write group plus every ledger write no arm resolved so far names (call it once all arms are resolved). */
  readonly floor: (cited: readonly string[]) => readonly string[]
}

function anonEffect(
  m: Exclude<CitedAnonMutation, { readonly kind: 'create' }>,
  probe: CustodyArm,
  cite: MissingAuthnCitation,
): Extract<DimensionBoundedEffect, { readonly kind: 'typed_state_delta' | 'twin_delete' }> {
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
  const m = req.mutation
  if (m.kind === 'create') {
    const b = m.bracket
    const arms = {
      anonSafeGet: cite.arm(b.anonSafeGetExchangeId),
      authControl: cite.arm(m.create),
      negControl: cite.arm(b.negControlExchangeId),
      probe,
      ownerBefore: cite.arm(m.ownerBefore),
      ownerAfter: cite.arm(m.ownerAfter),
      ownerAuthAfter: cite.arm(m.ownerAuthAfter),
      anonReadback: cite.arm(req.control.anonRead),
      outsiderReadback: cite.arm(req.control.outsiderRead),
      siblingGuard: cite.arm(m.siblingGuard),
      siblingGuardServed: cite.arm(m.siblingGuardServed),
    }
    // The kernel holds no host key (a KIS capsule never carries it): a replay checks each read's signature shape; the
    // host verified every read's HMAC under its key before citing it (`prove-db-insert-bracket.ts`). The
    // insert witness consumes no premise, so every cited handoff is judged there (any one rejects, never dropped).
    return dbRowInsertEvaluation(
      evaluateDbRowInsertStage({ p, bracket: b, arms, ledger, signingKey: null }),
      premises,
    )
  }
  const control = {
    kind: 'anon_read_denied',
    anonRead: cite.arm(req.control.anonRead),
    outsiderRead: cite.arm(req.control.outsiderRead),
  } as const
  const effect = anonEffect(m, probe, cite)
  return evaluateCausalProof<'authn'>(
    {
      claim: { dimension: 'authn', probe },
      control,
      entitlement: { kind: 'existing_entity_anon_mutation', ledger },
      effect: { ...effect, otherWrites: cite.floor(effect.otherWrites) },
      premises,
    },
    p,
  )
}

function assertNever(x: never): never {
  throw new TypeError(`unknown missing_authentication mutation ${JSON.stringify(x)}`)
}
