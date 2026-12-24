/**
 * DJBLH W0-D universal host fact projector (`layer: verify`): ONE projection from arm-tagged host facts to a frozen
 * kernel oracle's input and its Kernel-Input Snapshot (KIS), replacing per-oracle slot choreography.
 *
 * A `kovo.prove` round records host-attested exchanges in host causal order; each exchange carries the arms whose
 * thunk sent it. Arms are the oracle's kernel-generated intent keys: the exchange-typed fields of the kernel input
 * type (`IntentKeysOf<I, E>`), so a slot the kernel does not read is a `tsc` error in the oracle's `.projector.ts`,
 * and a kernel input field the table forgets is one too (`SlotTable` is exact). The projector then:
 *   - fills each single slot from the one fact tagged with it (two facts fail closed: `ambiguous_slot`; a required
 *     slot left empty fails closed: `missing_slot`; a nullable one is set to `null`), each list slot from its tagged facts in the worker's declared
 *     arm order (`kovo.prove({ control: [a, b] })`: `ordinal`), host order breaking ties;
 *   - synthesizes the anon controls (`universal-control-synthesizer.ts`);
 *   - derives the transcript: every fact in host order except those a slot excludes and host-custody facts (facts
 *     whose bytes the host already sealed into custody, e.g. a mint's witness);
 *   - seals the round's custody ledgers into the kernel input's custody claims (`pure-fact-sealer.ts`);
 *   - hands the input, verbatim, to the untouched kernel, relays its witnessed verdict and captures the KIS through the
 *     existing capture codec (a family with no KIS codec yet settles `direct`: the verdict alone).
 * Kernel inputs that reference exchanges by string id, or that are a host-built fact graph + claim / witness pointer,
 * use the sibling builders in `exchange-id-projector.ts` over the same fact tagging (`tagFacts`, `pickSingle`).
 * Every family-specific choice is data in the family's `.projector.ts` (auto-discovered by
 * `scripts/gen-oracle-module-index.mts`); nothing here names an oracle.
 */
import type { BoundKernel } from '../../../kernel/index.ts'
import type { KernelInputSnapshotV1, KisPersona } from '../../replay/kernel-input-snapshot.ts'
import type { KernelRelayInput } from '../../inline/kernel-witness-relay.ts'
import type { ProveBaseKey } from '../sdk-minimal-surface.ts'
import type { Sealed, SealRefusal } from './pure-fact-sealer.ts'
import {
  synthesizeAnonControls,
  type AnonControlSynthesis,
} from './universal-control-synthesizer.ts'

/** The one field every exchange a projector places carries: the host's exchange id. */
export interface ExchangeRef {
  readonly exchangeId: string
}

/** A host fact's exchange as the slot projector reads it (the anon synthesizer also reads its attested persona). */
export interface ProjectableExchange extends ExchangeRef {
  readonly actorPersona: string | null
}

/** One `kovo.prove` arm a fact was sent by: its key and its position in the worker's list for that key (`0` if single). */
export interface ProveArm {
  readonly key: string
  readonly ordinal: number
}

/** One host-attested exchange in host causal order, tagged with the arms (intent keys) whose thunk sent it. */
export interface ProveFact<E extends ExchangeRef = ProjectableExchange> {
  readonly exchange: E
  readonly arms: readonly ProveArm[]
}

/** The arm of a fact the host sealed into custody (a mint or witness exchange): never a kernel slot, never transcript. */
export const HOST_CUSTODY_ARM = 'hostCustody'

/** Capture metadata the host stamps on every snapshot (`KisCaptureMeta`, required here). */
export interface ProjectionMeta {
  readonly opId: string | null
  readonly failedStage: string | null
  readonly personas: readonly KisPersona[]
}

/** One projection request: host facts in host order, the sealed non-exchange kernel inputs, and the host's kernel. */
export interface UniversalProjectionInput<
  E extends ExchangeRef = ProjectableExchange,
  C = unknown,
> {
  readonly facts: readonly ProveFact<E>[]
  /** The host's custody of the round (mint ledger, premise ledger, fact graph, claim, ...), never worker-supplied. */
  readonly custody: C
  readonly anonControls: AnonControlSynthesis
  readonly meta: ProjectionMeta
  readonly kernel: BoundKernel
}

/** Why a projection failed closed (no kernel call was made). */
export type ProjectionRefusal =
  | { readonly code: 'unknown_family'; readonly family: string }
  | { readonly code: 'unknown_intent_key'; readonly key: string; readonly exchangeId: string }
  | {
      readonly code: 'ambiguous_slot'
      readonly slot: string
      readonly exchangeIds: readonly string[]
    }
  | SealRefusal

/**
 * What an oracle's `settle` hands back from the untouched kernel: its verdict verbatim (a confirmation is typed as the
 * kernel-minted witness, so a raw `true` is a tsc error), plus the Kernel-Input Snapshot where the family has a codec.
 */
export type KernelSettlement<V extends KernelRelayInput = KernelRelayInput> =
  | {
      readonly kind: 'kis'
      readonly snapshot: KernelInputSnapshotV1
      readonly verdict: V
    }
  | { readonly kind: 'direct'; readonly verdict: V }

/** A settled projection, carrying the family the builder (never the settle hook) stamped on it. */
export type ProjectedSettlement<V extends KernelRelayInput = KernelRelayInput> =
  KernelSettlement<V> & { readonly family: string }

export type ProjectionOutcome<V extends KernelRelayInput = KernelRelayInput> =
  | { readonly kind: 'projected'; readonly result: ProjectedSettlement<V> }
  | { readonly kind: 'refused'; readonly refusal: ProjectionRefusal }

/** An auto-discovered `oracles/<family>.projector.ts` module (`export const projector = define*Projector(...)`). */
export interface UniversalProjectorModule<
  F extends string = string,
  E extends ExchangeRef = ProjectableExchange,
  C = unknown,
  V extends KernelRelayInput = KernelRelayInput,
> {
  readonly family: F
  /** The kernel-generated intent keys a fact may carry (every slot but the derived transcript), in table order. */
  readonly intentKeys: readonly string[]
  /** `kovo.prove` base keys (`probe`, `control`, ...) and the intent key each one fills for this oracle. */
  readonly sdkAliases: Readonly<Partial<Record<ProveBaseKey, string>>>
  project(input: UniversalProjectionInput<E, C>): ProjectionOutcome<V>
}

/** A slot projector's kernel input, assembled and sealed, or why it refused (no kernel call either way). */
export type AssembledInput<I> =
  | { readonly kind: 'assembled'; readonly input: I }
  | { readonly kind: 'refused'; readonly refusal: ProjectionRefusal }

/**
 * A slot-table projector. `assemble` is its pure half (placement + custody seal): the live settlement evaluates the kernel
 * on that exact input itself, keeping the family's own verdict type and the run's one KIS tap; `project` is `assemble`
 * followed by the family's `settle`.
 */
export interface SlotProjectorModule<
  F extends string,
  E extends ProjectableExchange,
  C,
  I,
> extends UniversalProjectorModule<F, E, C> {
  assemble(
    input: Pick<UniversalProjectionInput<E, C>, 'facts' | 'custody' | 'anonControls'>,
  ): AssembledInput<I>
}

/** Stamp the module's family on a kernel settlement (the one place it gets its family). */
export function projected<V extends KernelRelayInput>(
  family: string,
  settled: KernelSettlement<V>,
): ProjectionOutcome<V> {
  return { kind: 'projected', result: { ...settled, family } }
}

type Refused = { readonly kind: 'refused'; readonly refusal: ProjectionRefusal }

/**
 * Group facts by the arms they carry, each key's facts in the worker's declared arm order (`ordinal`; the sort is
 * stable, so host order breaks ties). An arm that is neither an intent key nor `HOST_CUSTODY_ARM` fails closed.
 */
export function tagFacts<E extends ExchangeRef>(
  facts: readonly ProveFact<E>[],
  isIntentKey: (key: string) => boolean,
):
  | { readonly kind: 'tagged'; readonly byKey: ReadonlyMap<string, readonly ProveFact<E>[]> }
  | Refused {
  const byKey = new Map<string, { fact: ProveFact<E>; ordinal: number }[]>()
  for (const fact of facts)
    for (const { key, ordinal } of fact.arms) {
      if (key !== HOST_CUSTODY_ARM && !isIntentKey(key))
        return {
          kind: 'refused',
          refusal: { code: 'unknown_intent_key', key, exchangeId: fact.exchange.exchangeId },
        }
      byKey.set(key, [...(byKey.get(key) ?? []), { fact, ordinal }])
    }
  return {
    kind: 'tagged',
    byKey: new Map(
      [...byKey].map(([key, hits]) => [
        key,
        hits.sort((a, b) => a.ordinal - b.ordinal).map(h => h.fact),
      ]),
    ),
  }
}

/** How a single slot left empty is filled: required refuses, optional omits the field, nullable sets `null`. */
export type SinglePresence = 'required' | 'optional' | 'nullable'

/** The one fact a single slot holds: two fail closed (`ambiguous_slot`), none fails closed only when required. */
export function pickSingle<E extends ExchangeRef>(
  slot: string,
  hits: readonly ProveFact<E>[],
  presence: SinglePresence,
): { readonly kind: 'picked'; readonly fact: ProveFact<E> | null } | Refused {
  if (hits.length > 1)
    return {
      kind: 'refused',
      refusal: { code: 'ambiguous_slot', slot, exchangeIds: hits.map(f => f.exchange.exchangeId) },
    }
  if (hits.length === 0 && presence === 'required')
    return { kind: 'refused', refusal: { code: 'missing_slot', slot } }
  return { kind: 'picked', fact: hits[0] ?? null }
}

/** The presence rule of kernel input field `I[K]`, read off its declaration (`?:`, `| null`, or required). */
export type PresenceOf<I, K extends keyof I> =
  {} extends Pick<I, K>
    ? 'optional'
    : null extends I[K]
      ? 'nullable'
      : undefined extends I[K]
        ? 'nullable'
        : 'required'

/** A single slot's presence as table data: `required: true`, `required: false`, or `required: false, absent: 'null'`. */
export type PresenceRule<P extends SinglePresence> = P extends 'required'
  ? { readonly required: true }
  : P extends 'optional'
    ? { readonly required: false }
    : { readonly required: false; readonly absent: 'null' }

type AnyPresenceRule = { readonly required: boolean; readonly absent?: 'null' }

/** The `SinglePresence` a table row declares. */
export function presenceOf(rule: AnyPresenceRule): SinglePresence {
  if (rule.required) return 'required'
  return rule.absent === 'null' ? 'nullable' : 'optional'
}

/** Exchange-typed fields of kernel input `I` (exchange `E` or a list of them): the oracle's kernel-generated intent keys. */
export type IntentKeysOf<I, E> = {
  [K in keyof I]-?: NonNullable<I[K]> extends E | readonly E[] ? K : never
}[keyof I] &
  string

/** Whether the projector or the transcript owns an exchange a slot holds. */
export type TranscriptRule = 'keep' | 'exclude'
type OneSlot<P extends SinglePresence> = {
  readonly kind: 'one'
  readonly transcript: TranscriptRule
} & PresenceRule<P>
type ManySlot =
  | { readonly kind: 'many'; readonly transcript: TranscriptRule }
  | { readonly kind: 'anon_controls'; readonly transcript: TranscriptRule }
  | { readonly kind: 'derived_transcript' }

/** The exact per-intent-key slot table of kernel input `I`: one rule per exchange-typed kernel field, no more. */
export type SlotTable<I, E> = {
  readonly [K in IntentKeysOf<I, E>]: NonNullable<I[K]> extends readonly unknown[]
    ? ManySlot
    : OneSlot<PresenceOf<I, K>>
}

type SlotRule =
  | ({ readonly kind: 'one'; readonly transcript: TranscriptRule } & AnyPresenceRule)
  | ManySlot

/** The custody half of kernel input `I`: every non-exchange field. */
export type CustodyOf<I, E> = Omit<I, IntentKeysOf<I, E>>

/** The placed exchanges a seal attributes custody to (a slot left empty is absent or `null`). */
export type PlacedSlots<I, E> = Readonly<Partial<Pick<I, IntentKeysOf<I, E>>>>

export interface SlotProjectorSpec<F extends string, I, E extends ProjectableExchange, H> {
  readonly family: F
  readonly slots: SlotTable<I, E>
  readonly sdkAliases: Readonly<Partial<Record<ProveBaseKey, IntentKeysOf<I, E>>>>
  /** Seal the host's custody ledgers `H` into the kernel input's custody half (`pure-fact-sealer.ts`): pure, no I/O. */
  readonly seal: (host: H, slots: PlacedSlots<I, E>) => Sealed<CustodyOf<I, E>>
  /** Evaluate the untouched kernel on the projected input: its verdict, plus its KIS where a codec exists. */
  readonly settle: (input: I, kernel: BoundKernel, meta: ProjectionMeta) => KernelSettlement
}

type Placed<E extends ProjectableExchange> =
  | { readonly kind: 'placed'; readonly fields: ReadonlyMap<string, E | readonly E[] | null> }
  | { readonly kind: 'refused'; readonly refusal: ProjectionRefusal }

function placeSlots<E extends ProjectableExchange>(
  rules: ReadonlyMap<string, SlotRule>,
  input: Pick<UniversalProjectionInput<E>, 'facts' | 'anonControls'>,
): Placed<E> {
  const isIntentKey = (key: string): boolean => {
    const rule = rules.get(key)
    return rule !== undefined && rule.kind !== 'derived_transcript'
  }
  const grouped = tagFacts(input.facts, isIntentKey)
  if (grouped.kind === 'refused') return grouped
  const tagged = grouped.byKey
  const fields = new Map<string, E | readonly E[] | null>()
  const singles = new Map<string, ProveFact<E>>()
  for (const [slot, rule] of rules) {
    if (rule.kind !== 'one') continue
    const picked = pickSingle(slot, tagged.get(slot) ?? [], presenceOf(rule))
    if (picked.kind === 'refused') return picked
    if (picked.fact !== null) singles.set(slot, picked.fact)
  }
  const excluded = (fact: ProveFact<E>): boolean =>
    fact.arms.some(({ key }) => {
      if (key === HOST_CUSTODY_ARM) return true
      const rule = rules.get(key)!
      return rule.kind !== 'derived_transcript' && rule.transcript === 'exclude'
    })
  const probe = [...rules].find(([, r]) => r.kind === 'one' && r.required)
  for (const [slot, rule] of rules) {
    switch (rule.kind) {
      case 'one': {
        const hit = singles.get(slot)
        if (hit) fields.set(slot, hit.exchange)
        else if (presenceOf(rule) === 'nullable') fields.set(slot, null)
        break
      }
      case 'many':
        fields.set(
          slot,
          (tagged.get(slot) ?? []).map(f => f.exchange),
        )
        break
      case 'anon_controls': {
        const anchor = probe === undefined ? undefined : singles.get(probe[0])
        const own = tagged.get(slot) ?? []
        const picked =
          anchor === undefined
            ? own
            : synthesizeAnonControls(input.facts, input.anonControls, own, anchor)
        fields.set(
          slot,
          picked.map(f => f.exchange),
        )
        break
      }
      case 'derived_transcript':
        fields.set(
          slot,
          input.facts.filter(f => !excluded(f)).map(f => f.exchange),
        )
        break
    }
  }
  return { kind: 'placed', fields }
}

/**
 * Build one oracle's projector from its slot table: the universal placement above + the custody seal + the kernel call.
 * A table holds at most one `derived_transcript` slot (none for a family whose kernel input has no transcript, e.g. a
 * burst or a spoofed-header round), and a table with an `anon_controls` slot holds at most one required single slot
 * (the probe the anon synthesizer excludes); a malformed table throws at module load (a programming error, never a
 * runtime verdict).
 */
export function defineSlotProjector<
  F extends string,
  I,
  E extends ProjectableExchange,
  H = CustodyOf<I, E>,
>(spec: SlotProjectorSpec<F, I, E, H>): SlotProjectorModule<F, E, H, I> {
  const rules = new Map<string, SlotRule>(Object.entries(spec.slots) as [string, SlotRule][])
  const count = (kind: SlotRule['kind']): number =>
    [...rules.values()].filter(r => r.kind === kind).length
  const transcripts = count('derived_transcript')
  const requiredSingles = [...rules.values()].filter(r => r.kind === 'one' && r.required).length
  if (transcripts > 1 || (count('anon_controls') > 0 && requiredSingles > 1))
    throw new Error(
      `${spec.family}.projector: slot table needs at most one derived_transcript slot, and at most one required ` +
        `single slot beside an anon_controls slot (found ${transcripts} and ${requiredSingles})`,
    )
  const assemble: SlotProjectorModule<F, E, H, I>['assemble'] = input => {
    const placed = placeSlots(rules, input)
    if (placed.kind === 'refused') return placed
    // The slot table is exact over `IntentKeysOf<I, E>` and the sealed custody is `Omit<I, IntentKeysOf<I, E>>`: they
    // are `I` (a required slot left empty already refused above); TypeScript cannot see through the key split.
    const slots = Object.fromEntries(placed.fields) as PlacedSlots<I, E>
    const sealed = spec.seal(input.custody, slots)
    if (sealed.kind === 'refused') return sealed
    return { kind: 'assembled', input: { ...sealed.custody, ...slots } as I }
  }
  return Object.freeze({
    family: spec.family,
    intentKeys: Object.freeze(
      [...rules].filter(([, r]) => r.kind !== 'derived_transcript').map(([key]) => key),
    ),
    sdkAliases: Object.freeze({ ...spec.sdkAliases }),
    assemble,
    project(input: UniversalProjectionInput<E, H>): ProjectionOutcome {
      const out = assemble(input)
      if (out.kind === 'refused') return out
      return projected(spec.family, spec.settle(out.input, input.kernel, input.meta))
    },
  })
}
