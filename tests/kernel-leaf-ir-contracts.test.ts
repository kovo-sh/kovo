import assert from 'node:assert/strict'
import { test } from 'node:test'
import * as deltaTypes from '../src/server/kernel/ir/types-delta.ts'
import type {
  DeltaNormalization,
  ObservedDelta,
  UnobservedDelta,
} from '../src/server/kernel/ir/types-delta.ts'
import * as verdictTypes from '../src/server/kernel/ir/types-verdict.ts'
import type {
  PluginRefutingWitness,
  VerdictTaxonomy,
} from '../src/server/kernel/ir/types-verdict.ts'
import * as wireTypes from '../src/server/kernel/ir/types-wire.ts'
import type {
  ContradictedFact,
  HeaderPlane,
  QueryPlane,
  UnobservedFact,
  WireLookup,
} from '../src/server/kernel/ir/types-wire.ts'
import type {
  Attested,
  AttestedExchangeRef,
  ObservedDeltaWitness,
  ObservedUnchangedWitness,
} from '../src/shared/brands.ts'

type Accept<T extends true> = T
type Reject<T extends false> = T
type Assignable<From, To> = [From] extends [To] ? true : false
type Equal<A, B> = Assignable<A, B> extends true ? Assignable<B, A> : false

type Absent = Extract<WireLookup, { kind: 'absent' }>
type CompleteLines = {
  readonly kind: 'lines'
  readonly lines: readonly [readonly ['X-Note', ' a '], readonly ['x-note', '']]
  readonly captureTruncated: false
}
type WireContracts = [
  Accept<Equal<HeaderPlane['kind'], 'lines' | 'folded' | 'unrecorded'>>,
  Accept<Equal<QueryPlane['kind'], 'pairs' | 'unrecorded'>>,
  Accept<Assignable<CompleteLines, HeaderPlane>>,
  Reject<Assignable<Omit<CompleteLines, 'captureTruncated'>, HeaderPlane>>,
  Reject<Assignable<{ kind: 'pairs'; pairs: readonly [] }, QueryPlane>>,
  Reject<Assignable<{ kind: 'absent'; proof: {} }, Absent>>,
  Reject<Assignable<{ kind: 'single'; value: 'raw' }, WireLookup>>,
  Accept<Equal<keyof Extract<HeaderPlane, { kind: 'folded' }>, 'kind' | 'names'>>,
]

type Changed = Extract<ObservedDelta<number>, { kind: 'changed' }>
type Unchanged = Extract<ObservedDelta<number>, { kind: 'unchanged' }>
type DeltaContracts = [
  Accept<Equal<ObservedDelta['kind'], 'changed' | 'unchanged' | 'unobserved' | 'contradicted'>>,
  Accept<Equal<Changed['before'], Attested<number>>>,
  Accept<Equal<Changed['baseline'], AttestedExchangeRef>>,
  Accept<Equal<Changed['witness'], ObservedDeltaWitness>>,
  Accept<Equal<Unchanged['witness'], ObservedUnchangedWitness>>,
  Accept<Equal<Extract<ObservedDelta, { kind: 'unobserved' }>, UnobservedDelta>>,
  Reject<Assignable<Omit<Changed, 'baseline'> & { baseline: null }, ObservedDelta<number>>>,
  Reject<Assignable<Omit<Changed, 'readback'> & { readback: null }, ObservedDelta<number>>>,
  Reject<Assignable<Omit<Unchanged, 'baseline'> & { baseline: null }, ObservedDelta<number>>>,
  Reject<Assignable<UnobservedDelta, Changed | Unchanged>>,
  Reject<Assignable<ObservedDeltaWitness, ObservedUnchangedWitness>>,
  Reject<Assignable<{ kind: 'debt_regex'; debtId: 'unregistered' }, DeltaNormalization>>,
]

type Verdict = VerdictTaxonomy<
  'sample:mismatch',
  'mismatch',
  PluginRefutingWitness<'sample:mismatch'>
>
type Refuted = Extract<Verdict, { outcome: 'refuted' }>
type Inconclusive = Extract<Verdict, { outcome: 'inconclusive' }>
type VerdictContracts = [
  Accept<Equal<Verdict['outcome'], 'confirmed' | 'refuted' | 'inconclusive'>>,
  Accept<Equal<Extract<Verdict, { outcome: 'confirmed' }>['confirmed'], true>>,
  Accept<Equal<Refuted['confirmed'] | Inconclusive['confirmed'], false>>,
  Accept<Assignable<ContradictedFact | ObservedUnchangedWitness, Refuted['witness']>>,
  Reject<Assignable<UnobservedFact, Refuted['witness']>>,
  Reject<Assignable<Attested<unknown>, Refuted['witness']>>,
  Reject<Assignable<ObservedDeltaWitness, Refuted['witness']>>,
  Reject<Assignable<PluginRefutingWitness<'other:mismatch'>, Refuted['witness']>>,
  Reject<Assignable<'refuted', Inconclusive['gapClass']>>,
  Reject<Assignable<'glue', Inconclusive['gapClass']>>,
]

// @ts-expect-error Arbitrary attestations cannot be opted into the refutation witness slot.
type UntypedRefutation = VerdictTaxonomy<'sample:mismatch', 'mismatch', Attested<unknown>>

test('c63 leaf IR modules expose only type contracts', () => {
  for (const module of [wireTypes, deltaTypes, verdictTypes]) {
    assert.deepEqual(Object.keys(module), [])
  }
})
