/**
 * DJBLH W1-A0 exchange-id and fact-graph projector builders (`layer: verify`): the two kernel input shapes the slot
 * table of `universal-fact-projector.ts` cannot express, over the SAME arm tagging (`tagFacts`, `pickSingle`).
 *
 *   - `defineIdSlotProjector`: a kernel input that holds the round as one exchange list (its transcript) and names the
 *     exchanges it reads by string id (`mutationId`, `deniedBeforeGId`, a list of bridge ids, ...). Each id slot is
 *     filled with the exchange id of the fact tagged with it; the transcript is every fact in host order except
 *     host-custody facts (an id slot's exchange stays in the transcript: the kernel resolves ids against it).
 *   - `defineGraphProjector`: a kernel input built from host-attested facts the host already sealed (a fact graph +
 *     claim, a fact log + witness pointer). Its non-pointer fields come from host custody, checked present at
 *     settle time; its witness pointers are id slots filled exactly like the id builder's.
 * Both fail closed with a `ProjectionRefusal` before any kernel call: an arm that is not a declared id slot
 * (`unknown_intent_key`), two facts on a single id slot (`ambiguous_slot`), a required id slot or host input left
 * empty (`missing_slot`). Every family-specific choice is data in the family's `oracles/<family>.projector.ts`.
 */
import type { BoundKernel } from '../../../kernel/index.ts'
import type { KernelRelayInput } from '../../inline/kernel-witness-relay.ts'
import type { ProveBaseKey } from '../sdk-minimal-surface.ts'
import { sealRequiredCustody } from './pure-fact-sealer.ts'
import {
  HOST_CUSTODY_ARM,
  pickSingle,
  presenceOf,
  projected,
  tagFacts,
  type AssembledInput,
  type ExchangeRef,
  type KernelSettlement,
  type PresenceOf,
  type PresenceRule,
  type ProjectionMeta,
  type ProjectionOutcome,
  type ProjectionRefusal,
  type ProveFact,
  type UniversalProjectionInput,
  type UniversalProjectorModule,
} from './universal-fact-projector.ts'

/** String-typed fields of kernel input `I` (one exchange id or a list of them); the projector picks its id slots here. */
export type IdKeysOf<I> = {
  [K in keyof I]-?: NonNullable<I[K]> extends string | readonly string[] ? K : never
}[keyof I] &
  string

/** Fields of kernel input `I` holding a list of exchanges `E`: the candidates for the derived transcript. */
export type ExchangeListKeysOf<I, E> = {
  [K in keyof I]-?: NonNullable<I[K]> extends readonly E[] ? K : never
}[keyof I] &
  string

type IdSlot<I, K extends keyof I> =
  NonNullable<I[K]> extends readonly string[]
    ? { readonly kind: 'many' }
    : { readonly kind: 'one' } & PresenceRule<PresenceOf<I, K>>

/** The exact id-slot table over the chosen id keys `K`: one rule per key, its presence read off the kernel type. */
export type IdSlotTable<I, K extends IdKeysOf<I>> = { readonly [P in K]: IdSlot<I, P> }

type IdRule =
  | { readonly kind: 'many' }
  | { readonly kind: 'one'; readonly required: boolean; readonly absent?: 'null' }

type Settle<I, V extends KernelRelayInput = KernelRelayInput> = (
  input: I,
  kernel: BoundKernel,
  meta: ProjectionMeta,
) => KernelSettlement<V>

export interface IdSlotProjectorSpec<
  F extends string,
  I,
  E extends ExchangeRef,
  K extends IdKeysOf<I>,
  T extends ExchangeListKeysOf<I, E>,
> {
  readonly family: F
  readonly ids: IdSlotTable<I, K>
  /** The kernel input field holding the round's exchanges: every non-custody fact, in host order. */
  readonly transcript: T
  readonly sdkAliases: Readonly<Partial<Record<ProveBaseKey, K>>>
  readonly settle: Settle<I>
}

/** A host input's presence as table data: the graph projector checks a `required` one is present at settle time. */
export type InputTable<I, K extends keyof I> = {
  readonly [P in Exclude<keyof I, K> & string]-?: PresenceOf<I, P> extends 'required'
    ? 'required'
    : 'optional'
}

export interface GraphProjectorSpec<
  F extends string,
  I,
  K extends IdKeysOf<I>,
  V extends KernelRelayInput,
> {
  readonly family: F
  /** Every non-pointer kernel input field (fact graph, claim, fact log, policy ...): sealed host custody. */
  readonly inputs: InputTable<I, K>
  /** Witness pointers: kernel fields naming a host fact by exchange id, filled from the fact tagged with them. */
  readonly pointers: IdSlotTable<I, K>
  readonly sdkAliases: Readonly<Partial<Record<ProveBaseKey, K>>>
  readonly settle: Settle<I, V>
}

/**
 * An id-slot projector. `assemble` is its pure half (id placement + transcript), as on a slot projector: the live
 * settlement evaluates the kernel on that exact input itself, through the run's one KIS tap.
 */
export interface IdSlotProjectorModule<
  F extends string,
  E extends ExchangeRef,
  C,
  I,
> extends UniversalProjectorModule<F, E, C> {
  assemble(input: Pick<UniversalProjectionInput<E, C>, 'facts' | 'custody'>): AssembledInput<I>
}

type IdValue = string | readonly string[] | null
type Placed =
  | { readonly kind: 'placed'; readonly fields: ReadonlyMap<string, IdValue> }
  | { readonly kind: 'refused'; readonly refusal: ProjectionRefusal }

/** Fill every id slot from its tagged facts (a list slot in declared arm order); fails closed like the slot table. */
function placeIds<E extends ExchangeRef>(
  rules: ReadonlyMap<string, IdRule>,
  facts: readonly ProveFact<E>[],
): Placed {
  const grouped = tagFacts(facts, key => rules.has(key))
  if (grouped.kind === 'refused') return grouped
  const fields = new Map<string, IdValue>()
  for (const [slot, rule] of rules) {
    const hits = grouped.byKey.get(slot) ?? []
    if (rule.kind === 'many') {
      fields.set(
        slot,
        hits.map(f => f.exchange.exchangeId),
      )
      continue
    }
    const presence = presenceOf(rule)
    const picked = pickSingle(slot, hits, presence)
    if (picked.kind === 'refused') return picked
    if (picked.fact !== null) fields.set(slot, picked.fact.exchange.exchangeId)
    else if (presence === 'nullable') fields.set(slot, null)
  }
  return { kind: 'placed', fields }
}

const isHostCustody = (fact: ProveFact<ExchangeRef>): boolean =>
  fact.arms.some(({ key }) => key === HOST_CUSTODY_ARM)

/**
 * Build one oracle's projector over an exchange-id kernel input: the id slots, the transcript field, and the custody
 * half (`Omit<I, K | T>`, sealed by the host) together are `I`.
 */
export function defineIdSlotProjector<
  F extends string,
  I,
  E extends ExchangeRef,
  K extends IdKeysOf<I>,
  T extends ExchangeListKeysOf<I, E>,
>(spec: IdSlotProjectorSpec<F, I, E, K, T>): IdSlotProjectorModule<F, E, Omit<I, K | T>, I> {
  const rules = new Map<string, IdRule>(Object.entries(spec.ids) as [string, IdRule][])
  if (rules.has(spec.transcript))
    throw new Error(
      `${spec.family}.projector: transcript field ${spec.transcript} is also an id slot`,
    )
  const assemble: IdSlotProjectorModule<F, E, Omit<I, K | T>, I>['assemble'] = input => {
    const placed = placeIds(rules, input.facts)
    if (placed.kind === 'refused') return placed
    const transcript = input.facts.filter(f => !isHostCustody(f)).map(f => f.exchange)
    // The id table is exact over `K`, the transcript is `I[T]` and custody is `Omit<I, K | T>`: together they are
    // `I` (a required id left empty already refused above); TypeScript cannot see through the key split.
    const kernelInput = {
      ...input.custody,
      ...Object.fromEntries(placed.fields),
      [spec.transcript]: transcript,
    } as I
    return { kind: 'assembled', input: kernelInput }
  }
  return Object.freeze({
    family: spec.family,
    intentKeys: Object.freeze([...rules.keys()]),
    sdkAliases: Object.freeze({ ...spec.sdkAliases }),
    assemble,
    project(input: UniversalProjectionInput<E, Omit<I, K | T>>): ProjectionOutcome {
      const out = assemble(input)
      if (out.kind === 'refused') return out
      return projected(spec.family, spec.settle(out.input, input.kernel, input.meta))
    },
  })
}

/**
 * Build one oracle's projector over a host-sealed fact graph / witness kernel input: custody carries every non-pointer
 * field (a `required` one absent fails closed as `missing_slot`), the pointer table carries the witness ids. `V` keeps
 * the family's own verdict type for a live relay (`live-settlement.ts`).
 */
export function defineGraphProjector<
  F extends string,
  I,
  K extends IdKeysOf<I> = never,
  V extends KernelRelayInput = KernelRelayInput,
>(spec: GraphProjectorSpec<F, I, K, V>): UniversalProjectorModule<F, ExchangeRef, Omit<I, K>, V> {
  const rules = new Map<string, IdRule>(Object.entries(spec.pointers) as [string, IdRule][])
  const required = Object.entries(spec.inputs as Readonly<Record<string, 'required' | 'optional'>>)
    .filter(([, rule]) => rule === 'required')
    .map(([key]) => key)
  return Object.freeze({
    family: spec.family,
    intentKeys: Object.freeze([...rules.keys()]),
    sdkAliases: Object.freeze({ ...spec.sdkAliases }),
    project(input: UniversalProjectionInput<ExchangeRef, Omit<I, K>>): ProjectionOutcome<V> {
      const placed = placeIds(rules, input.facts)
      if (placed.kind === 'refused') return placed
      const sealed = sealRequiredCustody(input.custody, required)
      if (sealed.kind === 'refused') return sealed
      // The pointer table is exact over `K` and custody is `Omit<I, K>` (its required fields checked present above).
      const kernelInput = { ...sealed.custody, ...Object.fromEntries(placed.fields) } as I
      return projected(spec.family, spec.settle(kernelInput, input.kernel, input.meta))
    },
  })
}
