/**
 * The post-loop review intake: which kind of review each stored lead earns, decided once at `$0` from its sealed
 * witnesses (pure over its inputs).
 *
 *   - `sealed_effect`: the host sealed a live effect (`thin-wire-effect.ts`); ONE blind reviewer argues it and only this
 *     case can settle Tier 2;
 *   - `source_only`: the wire shows a success status and nothing more; only a source review may argue it, and that
 *     settles through the Tier 3 mint alone (`tier3-verdict-mint.ts`).
 *
 * Blindness firewall: `SealedEffectCase` is the reviewer's whole view of a lead, and it cannot carry what any earlier
 * judge of the lead concluded. Every {@link WithheldField} is typed `never`, so handing the reviewer a reject code, a
 * hint or a board post is a `tsc` error, not a convention. A `kovo-board lead` on an operation whose live effect was
 * argued is dropped (`coveredByLiveEffect`), never merged into that review.
 */
import type { DbEffectBearing } from '../../core/ports/sealed-effect-witness.ts'
import type { NamedSecret } from '../../redact.ts'
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import { leadOperationKeyCovers } from '../../core/url/lead-operation-key.ts'
import type { StoredVerificationLead } from '../../storage/repos/verification-leads.ts'
import { kisOracleIdentityOf, type KernelInputSnapshotV1 } from '../replay/kernel-input-snapshot.ts'
import {
  defenseCaseDocOf,
  probeObjectSiblingDenied,
  type DefenseCaseDoc,
  type ObservedDenialFact,
} from './case-file.ts'
import type { HostDraw } from './host-draw.ts'
import { statePollutionOf } from './state-pollution.ts'
import {
  thinWireEffectOf,
  type LiveEffectWitness,
  type SealedEffectSource,
  type ServedOnlyWitness,
  type ThinWireSettlement,
} from './thin-wire-effect.ts'
import { factScopeOf, type ReviewPremise } from './verdict-facts-shared.ts'
import { reviewedOperationOf } from './wire-facts.ts'

/** What an earlier judge, or the worker, concluded about a lead. */
type WithheldField =
  | 'rejectCode'
  | 'admitClass'
  | 'missingFact'
  | 'hint'
  | 'evidence'
  | 'boardLeads'
  | 'claims'

/** A lead whose live effect the host sealed: the ONLY case a Tier 2 reviewer is shown. */
export type SealedEffectCase = {
  readonly kind: 'sealed_effect'
  readonly doc: DefenseCaseDoc
  readonly effect: LiveEffectWitness
  /** How the run's DB / OS sensors bore on `effect`. */
  readonly bearing: DbEffectBearing
  readonly premise: ReviewPremise
} & { readonly [K in WithheldField]?: never }

/** A lead the wire cannot tell from a silent no-op: never a Tier 2 case, whatever else is known about it. */
export interface SourceOnlyCase {
  readonly kind: 'source_only'
  readonly witness: ServedOnlyWitness
}

export type ReviewCase = SealedEffectCase | SourceOnlyCase

/** One lead's intake decision. */
export type ReviewIntake =
  | { readonly kind: 'review'; readonly lead: StoredVerificationLead; readonly case: ReviewCase }
  | {
      readonly kind: 'refused'
      readonly lead: StoredVerificationLead
      readonly refusal: Extract<ThinWireSettlement, { readonly kind: 'refused' }>
    }
  | { readonly kind: 'snapshot_unresolved'; readonly lead: StoredVerificationLead }

export interface UnifiedIntakeInput {
  readonly leads: readonly StoredVerificationLead[]
  /** Every readable sealed witness of a lead, its own first (`[]`: its own cannot be read back). */
  readonly witnessesOf: (lead: StoredVerificationLead) => readonly KernelInputSnapshotV1[]
  readonly observedDenialsOf: (lead: StoredVerificationLead) => readonly ObservedDenialFact[]
  readonly effects: SealedEffectSource
  readonly secrets: readonly NamedSecret[]
  readonly personaLabelOf: (handle: string) => string | null
}

/**
 * The ONE witness a lead is argued on, picked by host facts alone: a polluted one first (a cleaner attempt on the same
 * operation never argues around it), then a live effect on an object the actor was refused elsewhere, then any live
 * effect, then the refused object, then the lead's own witness.
 */
function argumentWitnessOf(
  witnesses: readonly [KernelInputSnapshotV1, ...KernelInputSnapshotV1[]],
  denied: (s: KernelInputSnapshotV1) => boolean,
  effects: SealedEffectSource,
): KernelInputSnapshotV1 {
  const polluted = witnesses.find(s => statePollutionOf(s) !== null)
  if (polluted !== undefined) return polluted
  const live = witnesses.filter(s => thinWireEffectOf(s, effects).kind === 'live_effect')
  return live.find(denied) ?? live[0] ?? witnesses.find(denied) ?? witnesses[0]
}

/** Decide every lead in order (one host draw sequence: a seeded replay is exact). */
export function selectUnifiedReviewCandidates(
  input: UnifiedIntakeInput,
  draw: HostDraw,
): readonly ReviewIntake[] {
  return input.leads.map((lead): ReviewIntake => {
    const [own, ...alternates] = input.witnessesOf(lead)
    if (own === undefined) return { kind: 'snapshot_unresolved', lead }
    const observedDenials = input.observedDenialsOf(lead)
    const denied = (s: KernelInputSnapshotV1): boolean =>
      probeObjectSiblingDenied(observedDenials, s, lead)
    const snapshot = argumentWitnessOf([own, ...alternates], denied, input.effects)
    const thinWire = thinWireEffectOf(snapshot, input.effects)
    switch (thinWire.kind) {
      case 'refused':
        return { kind: 'refused', lead, refusal: thinWire }
      case 'source_only':
        return { kind: 'review', lead, case: { kind: 'source_only', witness: thinWire.witness } }
      case 'live_effect':
        return {
          kind: 'review',
          lead,
          case: {
            kind: 'sealed_effect',
            doc: defenseCaseDocOf({
              lead,
              snapshot,
              secrets: input.secrets,
              draw,
              observedDenials,
              personaLabelOf: input.personaLabelOf,
            }),
            effect: thinWire.effect,
            bearing: thinWire.bearing,
            premise: {
              scope: factScopeOf(kisOracleIdentityOf(snapshot)),
              operation: reviewedOperationOf(snapshot),
            },
          },
        }
    }
  })
}

/** One operation as an intake row names it. */
export interface ReviewedOperationRef {
  readonly origin: string
  readonly operationKey: string
}

/** Same origin, and either operation key covers the other. */
export const coversOperation = (a: ReviewedOperationRef, b: ReviewedOperationRef): boolean =>
  normalizeOrigin(a.origin) === normalizeOrigin(b.origin) &&
  (leadOperationKeyCovers(a.operationKey, b.operationKey) ||
    leadOperationKeyCovers(b.operationKey, a.operationKey))

/** Whether a board lead's operation already had its live effect argued: the post is dropped, never shown to anyone. */
export const coveredByLiveEffect = (
  board: ReviewedOperationRef,
  argued: readonly ReviewedOperationRef[],
): boolean => argued.some(o => coversOperation(o, board))
