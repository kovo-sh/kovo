import type {
  Attested,
  AttestedExchangeRef,
  ObservedDeltaWitness,
  ObservedUnchangedWitness,
} from '../../../shared/brands.ts'
import type { ContradictedFact, UnobservedFact } from './types-wire.ts'

export type { ObservedDeltaWitness, ObservedUnchangedWitness } from '../../../shared/brands.ts'

export type DeltaNormalization =
  | { readonly kind: 'exact' }
  | { readonly kind: 'observed_self_churn'; readonly volatilePaths: readonly string[] }
  | { readonly kind: 'debt_regex'; readonly debtId: 'debt:VOLATILE_METADATA_FIELD_RE' }

export type UnobservedDelta = { readonly kind: 'unobserved'; readonly fact: UnobservedFact }

export type ObservedDelta<S = string> =
  | {
      readonly kind: 'changed'
      readonly baseline: AttestedExchangeRef
      readonly readback: AttestedExchangeRef
      readonly before: Attested<S>
      readonly after: Attested<S>
      readonly normalizedBy: DeltaNormalization
      readonly witness: ObservedDeltaWitness
    }
  | {
      readonly kind: 'unchanged'
      readonly baseline: AttestedExchangeRef
      readonly readback: AttestedExchangeRef
      readonly state: Attested<S>
      readonly normalizedBy: DeltaNormalization
      readonly witness: ObservedUnchangedWitness
    }
  | UnobservedDelta
  | { readonly kind: 'contradicted'; readonly fact: ContradictedFact }
