/**
 * CO-T3: the id-addressed sealer's ledger-derived write floor (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM,
 * zero-regex, zero-wordlist). A cited request's `otherWrites` is only a floor: the sealer unions it with every UNNAMED
 * poisoning exchange of the sealed ledger (`poisons`: anything but a sealed, redirect-free, cookie-less safe read), so
 * an omitted write between a control and its probe, or inside an effect window, never opens that window. An arm is
 * named when the proof cites it in a role (resolved through `namingCitation`) or it is a dose member; premise arms are
 * not named, so they still poison (the intra-tenant sealer's K6 rule and the authz bridge's rule, one shape). A clean
 * client rejection (`isCleanClientRejection`: a complete single-operation REST 4xx with no redirect, `Authorization`,
 * partial RPC result or `Set-Cookie`) mutated nothing and minted no credential, so it is not injected (the bridge's
 * pre-anchor planted-row rule); a caller-cited write is always kept verbatim.
 */
import type { CustodyArm, FactEvidenceProjection } from '../../support/typed-outcome.ts'
import type { ReadDisclosureEffect } from '../effects/read-disclosure-effect.ts'
import type { CausalEffect, DimensionBoundedEffect } from '../evaluator.ts'
import { poisons } from './authz-causal-bridge-helpers.ts'
import { isCleanClientRejection } from './authz-wire-helpers.ts'
import { assertNever, type ArmId, type Citation } from './intra-tenant-causal-sealer.ts'

/** A citation that records every arm it resolves in a proof role (`named`); id groups are not recorded. */
export interface NamingCitation {
  readonly cite: Citation
  readonly named: ReadonlySet<string>
}

export function namingCitation(cite: Citation): NamingCitation {
  const named = new Set<string>()
  const record =
    (resolve: (id: ArmId) => CustodyArm) =>
    (id: ArmId): CustodyArm => {
      const arm = resolve(id)
      named.add(arm.fact.exchangeId)
      return arm
    }
  return { cite: { arm: record(cite.arm), safeRead: record(cite.safeRead), ids: cite.ids }, named }
}

/** Unions a cited write group with the ledger's unnamed poisoning exchanges (minus the group's own `members`). */
export type WriteFloor = (cited: readonly string[], members: readonly string[]) => readonly string[]

/** The floor over `ledger`, judged once every role arm is resolved (`named` is read at call time). */
export function ledgerWriteFloor(
  p: FactEvidenceProjection,
  ledger: readonly CustodyArm[],
  named: ReadonlySet<string>,
): WriteFloor {
  const poison = ledgerPoisonArms(p, ledger, named).map(a => a.fact.exchangeId)
  return (cited, members) => {
    const own = new Set(members)
    return [...new Set([...cited, ...poison.filter(id => !own.has(id))])]
  }
}

/**
 * PPIR-W0: the floor's injected arms (every unnamed poisoning exchange of the sealed ledger), for a leaf that judges
 * its quiet window by sealed host spans rather than by a cited write group (the mixed-op race's run windows).
 */
export function ledgerPoisonArms(
  p: FactEvidenceProjection,
  ledger: readonly CustodyArm[],
  named: ReadonlySet<string>,
): readonly CustodyArm[] {
  return ledger.filter(
    a => !named.has(a.fact.exchangeId) && poisons(p, a) && !isCleanClientRejection(p, a),
  )
}

export function floorDisclosure(d: ReadDisclosureEffect, floor: WriteFloor): ReadDisclosureEffect {
  return { ...d, otherWrites: floor(d.otherWrites, []) }
}

/** An effect naming its own quiet window's write group (a revoked grant's replay, a forged private-leaf read). */
type OwnWindowEffect = Extract<
  DimensionBoundedEffect,
  { readonly kind: 'read_replay_post_revoke' | 'baseline_private_leaf_read' }
>

/** An effect with its write group floored (a dose's own members are the dose, never an intrusion). */
export function floorEffect<O extends OwnWindowEffect>(
  e: CausalEffect | O,
  floor: WriteFloor,
): CausalEffect | O {
  switch (e.kind) {
    case 'read_replay_post_revoke':
    case 'baseline_private_leaf_read':
      return { ...e, otherWrites: floor(e.otherWrites, []) }
    case 'typed_state_delta':
      return { ...e, otherWrites: floor(e.otherWrites, []) }
    case 'count_dose': {
      const w = e.witness
      return { kind: e.kind, witness: { ...w, otherWrites: floor(w.otherWrites, w.doses) } }
    }
    case 'read_disclosure':
      return { kind: e.kind, disclosure: floorDisclosure(e.disclosure, floor) }
    default:
      return assertNever(e)
  }
}
