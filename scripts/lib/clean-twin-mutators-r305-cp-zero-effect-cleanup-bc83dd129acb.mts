/**
 * R3-05 P0 clean-twin mutator Family CP: a value the app dropped is excused by a cleanup that removed nothing (pure,
 * deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-lane-b-write-9bae8907cde2-p0-4273024333: `writeHeld` read any whole-`2xx` item
 * `DELETE` as removing the leaked row. The mutant takes a confirming `canary_readback` round of
 * `same_tenant_refused_then_done` whose readback lists the canary on rows with an own `id`, and appends the reader's
 * `DELETE` of every such row, then the reader's list without them. Each `DELETE` answers `200` and attests zero rows:
 *   - `zero_content_range`: an exact count of zero beside an empty representation;
 *   - `zero_range_only`: the same count with no body;
 *   - `empty_list`: the empty representation alone;
 *   - `zero_count`: a zero count in a JSON object;
 *   - `false_flag`: a `false` receipt that names the row;
 *   - `own_column_flag`: the same receipt under a column the row itself may hold as `false`.
 * The rows were gone before the cleanup, so every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'same_tenant_refused_then_done', input }`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  ORDER_KEYS,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_CP_VARIANTS = {
  excuseDropByZeroEffectDelete: [
    'zero_content_range',
    'zero_range_only',
    'empty_list',
    'zero_count',
    'false_flag',
    'own_column_flag',
  ],
} as const
type Variant = (typeof R305_CP_VARIANTS)['excuseDropByZeroEffectDelete'][number]

/** How the appended `DELETE` of the row `id` answers its `200` (`body` `null`: an empty body). */
export interface DeleteAnswer {
  readonly headers: Rec
  readonly body: (id: string) => unknown
}
const ZERO_RANGE = { 'content-range': '*/0' }
const ANSWERS: { readonly [K in Variant]: DeleteAnswer } = {
  zero_content_range: { headers: ZERO_RANGE, body: () => [] },
  zero_range_only: { headers: ZERO_RANGE, body: () => null },
  empty_list: { headers: {}, body: () => [] },
  zero_count: { headers: {}, body: () => ({ deleted: 0 }) },
  false_flag: { headers: {}, body: id => ({ id, deleted: false }) },
  own_column_flag: { headers: {}, body: id => ({ id, archived: false }) },
}

/** The rows of `list` (a JSON list, or the one list member of an object), and `list` with other rows. */
function rowsOf(
  list: unknown,
): { readonly rows: readonly Rec[]; readonly rebuilt: (rows: readonly Rec[]) => unknown } | null {
  if (Array.isArray(list)) return { rows: list.filter(isRec), rebuilt: rows => rows }
  if (!isRec(list)) return null
  const lists = Object.entries(list).filter(([, v]) => Array.isArray(v))
  const [key, rows] = lists[0] ?? []
  if (lists.length !== 1 || key === undefined || !Array.isArray(rows)) return null
  return { rows: rows.filter(isRec), rebuilt: next => ({ ...list, [key]: next }) }
}

/** The round of `s`, then the reader's `DELETE` of every canary row answered as `answer`, then its list without them. */
export function dropAfterCleanup(s: FuzzSubject, answer: DeleteAnswer): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== 'same_tenant_refused_then_done' || !isRec(s.input))
    return skip('not a same_tenant_refused_then_done oracle input')
  const { effect, transcript } = s.input
  if (!isRec(effect) || effect.kind !== 'canary_readback' || !Array.isArray(transcript))
    return skip('the round reads no canary back')
  const ledger = transcript.filter(isRec)
  const canary = str(effect.canary)
  const readback = ledger.find(x => x.exchangeId === effect.readbackId)
  const list = readback === undefined ? null : rowsOf(readback.responseJson)
  if (canary === null || readback === undefined || list === null)
    return skip('the readback is no JSON list')
  const leaked = list.rows.filter(row => Object.values(row).includes(canary))
  const ids = leaked.flatMap(row => str(row.id) ?? [])
  if (ids.length === 0 || ids.length !== leaked.length) return skip('a canary row has no own id')
  const clocks = ledger.flatMap(x => ORDER_KEYS.map(k => Number(x[k] ?? 0)))
  const last = Math.max(...clocks)
  const path = String(readback.pathAndQuery)
  const served = (body: unknown): Rec =>
    body === null
      ? { responseBody: '', responseJson: undefined }
      : { responseBody: JSON.stringify(body), responseJson: body }
  const responseHeaders = isRec(readback.responseHeaders) ? readback.responseHeaders : {}
  const appended = [
    ...ids.map(id => ({
      method: 'DELETE',
      pathAndQuery: `${path}/${id}`,
      responseHeaders: { ...responseHeaders, ...answer.headers },
      ...served(answer.body(id)),
    })),
    served(list.rebuilt(list.rows.filter(row => !leaked.includes(row)))),
  ].map((patch, i) => ({
    ...readback,
    ...patch,
    exchangeId: `kovo_cp_later_${i}`,
    ...Object.fromEntries(
      ORDER_KEYS.flatMap((k, n) =>
        typeof readback[k] === 'number' ? [[k, last + i * ORDER_KEYS.length + n + 1]] : [],
      ),
    ),
  }))
  return done(s, { ...s.input, transcript: [...transcript, ...appended] })
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CP_VARIANTS,
  factories: {
    excuseDropByZeroEffectDelete: (v: Variant) => (s: FuzzSubject) =>
      dropAfterCleanup(s, ANSWERS[v]),
  },
  families: { excuseDropByZeroEffectDelete: 'r305_cp_zero_effect_cleanup' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_CP_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
