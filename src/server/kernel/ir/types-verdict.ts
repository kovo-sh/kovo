import type { LeadRejectClass } from '../../../lead.ts'
import type { Attested, ObservedUnchangedWitness } from '../../../shared/brands.ts'
import type { ContradictedFact, UnobservedFact } from './types-wire.ts'

export type RefutationKind =
  | 'safe_target_behavior'
  | 'contradicted_wire_fact'
  | 'public_or_shared_resource'
  | 'intervening_grant'
  | 'self_owned_or_same_scope'

/** A seal-attested plugin refutation scoped to its registry guard. */
export type PluginRefutingWitness<Guard extends string = string> = Attested<{
  readonly kind: 'plugin_refutation'
  readonly guard: Guard
}>

export type RefutingWitness<PluginW extends PluginRefutingWitness = never> =
  | ContradictedFact
  | ObservedUnchangedWitness
  | PluginW

export type VerdictTaxonomy<
  Guard extends string,
  Code extends string,
  PluginW extends PluginRefutingWitness<Guard> = never,
  Ev = Readonly<Record<string, unknown>>,
> =
  | {
      readonly outcome: 'confirmed'
      readonly confirmed: true
      readonly oracleId: string
      readonly reason: string
      readonly evidence: Ev
    }
  | {
      readonly outcome: 'refuted'
      readonly confirmed: false
      readonly oracleId: string
      readonly guard: Guard
      readonly code: Code
      readonly refutationKind: RefutationKind
      readonly witness: RefutingWitness<PluginW>
      readonly reason: string
      readonly evidence?: Partial<Ev>
    }
  | {
      readonly outcome: 'inconclusive'
      readonly confirmed: false
      readonly oracleId: string
      readonly guard: Guard
      readonly code: Code
      readonly gapClass: Exclude<LeadRejectClass, 'refuted' | 'glue'>
      readonly fact: UnobservedFact | null
      readonly reason: string
      readonly evidence?: Partial<Ev>
    }
