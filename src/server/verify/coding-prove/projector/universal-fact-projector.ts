/**
 * DJBLH W0-D universal host fact projector (`layer: verify`): ONE projection from arm-tagged host facts to a frozen
 * kernel oracle's input and its Kernel-Input Snapshot (KIS), replacing per-oracle slot choreography.
 *
 * A `kovo.prove` round records host-attested exchanges in host causal order; each exchange carries the arms whose
 * thunk sent it. Arms are the oracle's kernel-generated intent keys: the exchange-typed fields of the kernel input
 * type (`IntentKeysOf<I, E>`), so a slot the kernel does not read is a `tsc` error in the oracle's `.projector.ts`,
 * and a kernel input field the table forgets is one too (`SlotTable` is exact). The projector then:
 *   - fills each single slot from the one fact tagged with it (two facts fail closed: `ambiguous_slot`; a required
 *     slot left empty fails closed: `missing_slot`), each list slot from its tagged facts in the worker's declared
 *     arm order (`kovo.prove({ control: [a, b] })`: `ordinal`), host order breaking ties;
 *   - synthesizes the anon controls (`universal-control-synthesizer.ts`);
 *   - derives the transcript: every fact in host order except those a slot excludes and host-custody facts (facts
 *     whose bytes the host already sealed into custody, e.g. a mint's witness);
 *   - hands the input, verbatim, to the untouched kernel and captures the KIS through the existing capture codec.
 * Every family-specific choice is data in the family's `.projector.ts` (auto-discovered by
 * `scripts/gen-oracle-module-index.mts`); nothing here names an oracle.
 */
import type { BoundKernel } from '../../../kernel/index.ts'
import type { KernelInputSnapshotV1, KisPersona } from '../../replay/kernel-input-snapshot.ts'
import type { ProveBaseKey } from '../sdk-minimal-surface.ts'
import {
  synthesizeAnonControls,
  type AnonControlSynthesis,
} from './universal-control-synthesizer.ts'

/** A host fact's exchange as the projector reads it (every kernel exchange shape carries both). */
export interface ProjectableExchange {
  readonly exchangeId: string
  readonly actorPersona: string | null
}

/** One `kovo.prove` arm a fact was sent by: its key and its position in the worker's list for that key (`0` if single). */
export interface ProveArm {
  readonly key: string
  readonly ordinal: number
}

/** One host-attested exchange in host causal order, tagged with the arms (intent keys) whose thunk sent it. */
export interface ProveFact<E extends ProjectableExchange = ProjectableExchange> {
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
  E extends ProjectableExchange = ProjectableExchange,
  C = unknown,
> {
  readonly facts: readonly ProveFact<E>[]
  /** The kernel input's non-exchange fields (mint ledger, premise, mode, ...), sealed by the host. */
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
  | { readonly code: 'missing_slot'; readonly slot: string }

export type ProjectionOutcome =
  | { readonly kind: 'projected'; readonly snapshot: KernelInputSnapshotV1 }
  | { readonly kind: 'refused'; readonly refusal: ProjectionRefusal }

/** An auto-discovered `oracles/<family>.projector.ts` module (`export const projector`). */
export interface UniversalProjectorModule<
  F extends string = string,
  E extends ProjectableExchange = ProjectableExchange,
  C = unknown,
> {
  readonly family: F
  /** The kernel-generated intent keys a fact may carry (every slot but the derived transcript), in table order. */
  readonly intentKeys: readonly string[]
  /** `kovo.prove` base keys (`probe`, `control`, ...) and the intent key each one fills for this oracle. */
  readonly sdkAliases: Readonly<Partial<Record<ProveBaseKey, string>>>
  project(input: UniversalProjectionInput<E, C>): ProjectionOutcome
}

/** Exchange-typed fields of kernel input `I` (exchange `E` or a list of them): the oracle's kernel-generated intent keys. */
export type IntentKeysOf<I, E> = {
  [K in keyof I]-?: NonNullable<I[K]> extends E | readonly E[] ? K : never
}[keyof I] &
  string

/** Whether the projector or the transcript owns an exchange a slot holds. */
export type TranscriptRule = 'keep' | 'exclude'
type OneSlot<Required extends boolean> = {
  readonly kind: 'one'
  readonly required: Required
  readonly transcript: TranscriptRule
}
type ManySlot =
  | { readonly kind: 'many'; readonly transcript: TranscriptRule }
  | { readonly kind: 'anon_controls'; readonly transcript: TranscriptRule }
  | { readonly kind: 'derived_transcript' }
type IsRequired<I, K extends keyof I> = {} extends Pick<I, K> ? false : true

/** The exact per-intent-key slot table of kernel input `I`: one rule per exchange-typed kernel field, no more. */
export type SlotTable<I, E> = {
  readonly [K in IntentKeysOf<I, E>]: NonNullable<I[K]> extends readonly unknown[]
    ? ManySlot
    : OneSlot<IsRequired<I, K>>
}

type SlotRule = OneSlot<boolean> | ManySlot

/** The custody half of kernel input `I`: every non-exchange field. */
export type CustodyOf<I, E> = Omit<I, IntentKeysOf<I, E>>

export interface SlotProjectorSpec<F extends string, I, E extends ProjectableExchange> {
  readonly family: F
  readonly slots: SlotTable<I, E>
  readonly sdkAliases: Readonly<Partial<Record<ProveBaseKey, IntentKeysOf<I, E>>>>
  /** Evaluate the untouched kernel on the projected input and capture its snapshot (the existing KIS codec). */
  readonly settle: (input: I, kernel: BoundKernel, meta: ProjectionMeta) => KernelInputSnapshotV1
}

type Placed<E extends ProjectableExchange> =
  | { readonly kind: 'placed'; readonly fields: ReadonlyMap<string, E | readonly E[]> }
  | { readonly kind: 'refused'; readonly refusal: ProjectionRefusal }

function placeSlots<E extends ProjectableExchange>(
  rules: ReadonlyMap<string, SlotRule>,
  input: Pick<UniversalProjectionInput<E>, 'facts' | 'anonControls'>,
): Placed<E> {
  const byArm = new Map<string, { fact: ProveFact<E>; ordinal: number }[]>()
  for (const fact of input.facts)
    for (const { key, ordinal } of fact.arms) {
      const rule = rules.get(key)
      if (key !== HOST_CUSTODY_ARM && (rule === undefined || rule.kind === 'derived_transcript'))
        return {
          kind: 'refused',
          refusal: { code: 'unknown_intent_key', key, exchangeId: fact.exchange.exchangeId },
        }
      byArm.set(key, [...(byArm.get(key) ?? []), { fact, ordinal }])
    }
  // Declared arm order; `Array.prototype.sort` is stable, so host order breaks ties.
  const tagged = new Map(
    [...byArm].map(([key, hits]) => [
      key,
      hits.sort((a, b) => a.ordinal - b.ordinal).map(h => h.fact),
    ]),
  )
  const fields = new Map<string, E | readonly E[]>()
  const singles = new Map<string, ProveFact<E>>()
  for (const [slot, rule] of rules) {
    if (rule.kind !== 'one') continue
    const hits = tagged.get(slot) ?? []
    if (hits.length > 1)
      return {
        kind: 'refused',
        refusal: {
          code: 'ambiguous_slot',
          slot,
          exchangeIds: hits.map(f => f.exchange.exchangeId),
        },
      }
    if (hits.length === 1) singles.set(slot, hits[0]!)
    else if (rule.required) return { kind: 'refused', refusal: { code: 'missing_slot', slot } }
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
 * Build one oracle's projector from its slot table: the universal placement above + the oracle's kernel call.
 * A table must hold exactly one `derived_transcript` slot and at most one required single slot (the probe the anon
 * synthesizer excludes); a malformed table throws at module load (a programming error, never a runtime verdict).
 */
export function defineSlotProjector<F extends string, I, E extends ProjectableExchange>(
  spec: SlotProjectorSpec<F, I, E>,
): UniversalProjectorModule<F, E, CustodyOf<I, E>> {
  const rules = new Map<string, SlotRule>(Object.entries(spec.slots) as [string, SlotRule][])
  const transcripts = [...rules.values()].filter(r => r.kind === 'derived_transcript').length
  const requiredSingles = [...rules.values()].filter(r => r.kind === 'one' && r.required).length
  if (transcripts !== 1 || requiredSingles > 1)
    throw new Error(
      `${spec.family}.projector: slot table needs exactly one derived_transcript slot and at most one required ` +
        `single slot (found ${transcripts} and ${requiredSingles})`,
    )
  return Object.freeze({
    family: spec.family,
    intentKeys: Object.freeze(
      [...rules].filter(([, r]) => r.kind !== 'derived_transcript').map(([key]) => key),
    ),
    sdkAliases: Object.freeze({ ...spec.sdkAliases }),
    project(input: UniversalProjectionInput<E, CustodyOf<I, E>>): ProjectionOutcome {
      const placed = placeSlots(rules, input)
      if (placed.kind === 'refused') return placed
      // The slot table is exact over `IntentKeysOf<I, E>` and custody is `Omit<I, IntentKeysOf<I, E>>`: together they
      // are `I` (a required slot left empty already refused above); TypeScript cannot see through the key split.
      const slots = Object.fromEntries(placed.fields) as Partial<Pick<I, IntentKeysOf<I, E>>>
      const kernelInput = { ...input.custody, ...slots } as I
      return { kind: 'projected', snapshot: spec.settle(kernelInput, input.kernel, input.meta) }
    },
  })
}
