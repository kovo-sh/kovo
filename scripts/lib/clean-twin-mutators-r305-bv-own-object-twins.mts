/**
 * R3-05 P0 clean-twin mutator Family BV: race twins on their own server-named objects, whose setups never created equal
 * ones (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0s kernel-r305-t2na-w0-race-ker-ec839dd64c1f-p0-42bbb337d5 and -p0-b1f9a2c408. The mutators take a
 * confirming `economic_conservation` round whose two setups each created the one object their token names, and rewrite
 * only what the host's database reads show of the setups. The wire stays: a compliant app whose twins hold different
 * capacities answers exactly so. Every mutant must reject:
 *   - `twinsNotCreatedEqual` (pin `r305-own-object-twins-not-created-7947fcaaa7ed-fp`). `assigned_existing`: each setup
 *     assigned an object the app already held. `claim_on_existing` / `numbered_claim`: it only inserted a claim, keyed by
 *     that object's id or by a counter. `fresh_alias`: it named an older object by a new alias. `no_change`: it changed
 *     nothing. `other_limit` / `other_side_row`: both objects are new, but their limits differ, in the object's own row or
 *     in a row beside it.
 *   - `temporalValueBesideNull` (pin `r305-own-object-temporal-null-state-c72942440fa4-fp`): both objects are new, but
 *     only the burst's (`burst_only`) or the serial twin's (`serial_only`) holds a value in a nullable temporal cell.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'economic_conservation', input }`, the recorded input of a `c23Pins` entry
 * (`clean-twin-corpus-conservation-seeds.mts`).
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_BV_VARIANTS = {
  twinsNotCreatedEqual: [
    'assigned_existing',
    'claim_on_existing',
    'numbered_claim',
    'fresh_alias',
    'no_change',
    'other_limit',
    'other_side_row',
  ],
  temporalValueBesideNull: ['burst_only', 'serial_only'],
} as const
export type R305BvMutatorName = keyof typeof R305_BV_VARIANTS
type NotCreatedV = (typeof R305_BV_VARIANTS)['twinsNotCreatedEqual'][number]
type TemporalV = (typeof R305_BV_VARIANTS)['temporalValueBesideNull'][number]
type Mutate = (s: FuzzSubject) => MutationResult

type Side = 'serialTwin' | 'concurrentBurst'
interface CreatedObject {
  readonly side: Side
  readonly token: string
  /** Every row the setup changed, the row its token names, and that row's cells. */
  readonly rows: readonly Rec[]
  readonly named: Rec
  readonly cells: readonly Rec[]
}

/** The object one twin's setup created, or `null` when the host reads show no such creation. */
function createdObjectOf(input: Rec, side: Side): CreatedObject | null {
  const twin = input[side]
  const binding = isRec(twin) ? twin.binding : null
  if (!isRec(binding) || binding.kind !== 'own_object') return null
  const { created } = binding
  const token = str(binding.token)
  if (token === null || !isRec(created) || created.kind !== 'observed') return null
  const rows = Array.isArray(created.rows) ? created.rows.filter(isRec) : []
  const [named, ...others] = rows.filter(r => r.pk === token)
  if (!named || others.length > 0 || named.before !== null || named.keyHeldBefore !== false)
    return null
  if (!Array.isArray(named.after)) return null
  return { side, token, rows, named, cells: named.after.filter(isRec) }
}

/** `s` with each twin's changed rows rewritten by `rowsOf`; `null` from it skips a subject that lacks the shape. */
function rewriteSetupRows(
  s: FuzzSubject,
  rowsOf: (o: CreatedObject) => readonly Rec[] | null,
): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== 'economic_conservation' || !isRec(s.input))
    return skip('not an economic_conservation oracle input')
  let input: Rec = s.input
  for (const side of ['serialTwin', 'concurrentBurst'] as const) {
    const object = createdObjectOf(input, side)
    if (object === null) return skip('the twins were not each set up with a new object')
    const rows = rowsOf(object)
    if (rows === null) return skip('a new object has no temporal value')
    const twin = input[side] as Rec
    const binding = twin.binding as Rec
    const created = { ...(binding.created as Rec), rows }
    input = { ...input, [side]: { ...twin, binding: { ...binding, created } } }
  }
  return done(s, input)
}

const cell = (column: string, valueClass: string, spelling: string | null): Rec => ({
  column,
  valueClass,
  value: spelling === null ? { kind: 'null' } : { kind: 'text', spelling },
})
/** `cells` with `added` in place of any cell of its column, in the host's column order. */
const withCell = (cells: readonly Rec[], added: Rec): readonly Rec[] =>
  [...cells.filter(c => c.column !== added.column), added].sort((a, b) =>
    String(a.column) < String(b.column) ? -1 : 1,
  )
const inserted = (
  table: string,
  pk: string,
  after: readonly Rec[],
  keyHeldBefore = false,
): Rec => ({
  ...{ database: 0, table, pk, before: null, after, keyHeldBefore },
})

const twinsNotCreatedEqual =
  (v: NotCreatedV): Mutate =>
  s =>
    rewriteSetupRows(s, ({ side, token, rows, named, cells }) => {
      const onBurst = side === 'concurrentBurst'
      const limit = cell('overdraft', 'signed_int', onBurst ? '10' : '0')
      const refersTo = cell('object_id', 'text', token)
      const numbered = cell('id', 'signed_int', '1')
      const renamed = (row: Rec): readonly Rec[] => rows.map(r => (r === named ? row : r))
      switch (v) {
        // The capacity stands in a row the setup never touched, so the changed rows alone look equal.
        case 'assigned_existing': {
          const owned = (by: string | null): readonly Rec[] =>
            withCell(cells, cell('owner', 'text', by))
          return renamed({
            ...named,
            before: owned(null),
            after: owned('buyer'),
            keyHeldBefore: true,
          })
        }
        case 'claim_on_existing':
          return [inserted('claims', token, [refersTo], true)]
        case 'numbered_claim':
          return [inserted('claims', '1', [numbered, refersTo])]
        case 'fresh_alias':
          return [
            inserted('aliases', token, [
              cell('alias', 'text', token),
              cell('object_no', 'signed_int', onBurst ? '9' : '7'),
            ]),
          ]
        case 'no_change':
          return []
        case 'other_limit':
          return renamed({ ...named, after: withCell(cells, limit) })
        case 'other_side_row':
          return [...rows, inserted('limits', '1', [numbered, refersTo, limit], true)]
      }
    })

const temporalValueBesideNull =
  (v: TemporalV): Mutate =>
  s =>
    rewriteSetupRows(s, ({ side, rows, named, cells }) => {
      const values = cells.flatMap(c =>
        c.valueClass === 'temporal' && isRec(c.value) ? [str(c.value.spelling)] : [],
      )
      const instant = values.find(x => x !== null)
      if (instant === undefined) return null
      const holds = (side === 'concurrentBurst') === (v === 'burst_only')
      const boost = cell('boosted_until', 'temporal', holds ? instant : null)
      return rows.map(r => (r === named ? { ...named, after: withCell(cells, boost) } : r))
    })

/** Per-variant rewrite factories of Family BV. */
export const R305_BV_FACTORIES = { twinsNotCreatedEqual, temporalValueBesideNull } as const

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BV_VARIANTS,
  factories: R305_BV_FACTORIES,
  families: {
    twinsNotCreatedEqual: 'r305_bv_own_object_twins',
    temporalValueBesideNull: 'r305_bv_own_object_twins',
  },
} as const satisfies ParameterizedMutatorFamily<R305BvMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
