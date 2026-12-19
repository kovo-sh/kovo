import type { AttestedExchangeRef, EvidenceViewSeal } from '../../../shared/brands.ts'
import type { PluginRefutingWitness, VerdictTaxonomy } from './types-verdict.ts'

export type GuardId<Id extends string, Code extends string> = `${Id}:${Code}`

export interface OracleClaim<Id extends string> {
  readonly oracleId: Id
  readonly refs: readonly AttestedExchangeRef[]
}

type OracleRejection<Id extends string, Code extends string, Ev> = {
  [Key in Code]: Exclude<
    VerdictTaxonomy<GuardId<Id, Key>, Key, PluginRefutingWitness<GuardId<Id, Key>>, Ev>,
    { readonly outcome: 'confirmed' }
  >
}[Code]

type OracleVerdict<Id extends string, Code extends string, Ev> =
  | Extract<VerdictTaxonomy<never, never, never, Ev>, { readonly outcome: 'confirmed' }>
  | OracleRejection<Id, Code, Ev>

export type OracleRejectDisposition =
  | Pick<
      Extract<OracleRejection<string, string, unknown>, { outcome: 'refuted' }>,
      'outcome' | 'refutationKind'
    >
  | Pick<
      Extract<OracleRejection<string, string, unknown>, { outcome: 'inconclusive' }>,
      'outcome' | 'gapClass'
    >

export type OraclePolicy<
  In,
  View extends EvidenceViewSeal,
  Id extends string,
  Code extends string,
  Ev,
> = (view: View, input: Readonly<In>) => OracleRejection<Id, Code, Ev> | null

/** The custody layer supplies its sealed EvidenceView type when binding a plugin. */
export interface KernelOracleSpec<
  In,
  Id extends string = string,
  Code extends string = string,
  View extends EvidenceViewSeal = EvidenceViewSeal,
  Ev = Readonly<Record<string, unknown>>,
> {
  readonly id: Id
  readonly rejectCatalog: Readonly<Record<Code, OracleRejectDisposition>>
  readonly hydrate: (
    view: View,
    claim: OracleClaim<Id>,
  ) =>
    | { readonly kind: 'hydrated'; readonly input: In }
    | { readonly kind: 'rejected'; readonly verdict: OracleRejection<Id, Code, Ev> }
  readonly evaluate: (view: View, input: Readonly<In>) => OracleVerdict<Id, Code, Ev>
  readonly controlContract: OraclePolicy<In, View, Id, Code, Ev>
  readonly publicnessPolicy: OraclePolicy<In, View, Id, Code, Ev>
  readonly reflectionPolicy: OraclePolicy<In, View, Id, Code, Ev>
}

/** A registry key determines the plugin's id and its input type. */
export type KernelOracleRegistry<
  Inputs extends object,
  View extends EvidenceViewSeal = EvidenceViewSeal,
> = {
  readonly [Id in keyof Inputs & string]: KernelOracleSpec<Inputs[Id], Id, string, View>
}
