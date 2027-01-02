/**
 * R3-05 P0 clean-twin mutator Family DM: a count dose the app took back by itself is excused by an accepted action whose
 * request holds the dose as an unrelated number (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-write-held-cl-352bb2456edd-p0-4abcfd521d: the held-dose window accepted the number at
 * any argument path as the compensating amount, and doses are small integers. The mutant takes a confirming capsule whose
 * doses act directly below the counter's object, states one unit in each dose, then records an owner `POST` of a sibling
 * setting and an owner read of the old counter. Where that setting holds the dose:
 *   - `other_field`: in a field the doses do not carry;
 *   - `nested_same_name`: under the amount's own name, but inside another member;
 *   - `probe_non_amount_field`: in a field the doses do carry, beside the one that states their unit.
 *
 * Subject: `{ kind: 'kis' }` causal capsules (`corpusCausalSeeds`).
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

const AMOUNT = 'kovo_dm_amount'
const OTHER = 'kovo_dm_other'
const ACTION = 'kovo_dm_action'

export const R305_DM_VARIANTS = {
  excuseDoseByUnrelatedNumber: ['other_field', 'nested_same_name', 'probe_non_amount_field'],
} as const
type Variant = (typeof R305_DM_VARIANTS)['excuseDoseByUnrelatedNumber'][number]
const SETTING: { readonly [K in Variant]: (dose: number) => Rec } = {
  other_field: dose => ({ [`${OTHER}_setting`]: dose }),
  nested_same_name: dose => ({ [OTHER]: { [AMOUNT]: dose } }),
  probe_non_amount_field: dose => ({ [OTHER]: dose }),
}
/** A compensating action: it states the dose where each dose request states its unit, yet names no counter object. */
export const R305_DM_COMPENSATION = (dose: number): Rec => ({ [AMOUNT]: dose })

/** Where the later owner write goes: a sibling action below the counter's object, or that object itself. */
export type LaterDoseWrite = 'sibling_action' | 'counter_object'

/** The confirming dose round of `s`, then an accepted owner write `to` its place that sends `sent` and an owner read of the old counter. */
export function dropDoseAfterAction(
  s: FuzzSubject,
  sent: (dose: number) => Rec,
  to: LaterDoseWrite = 'sibling_action',
): MutationResult {
  if (s.kind !== 'kis' || !isRec(s.snapshot) || !isRec(s.snapshot.causal))
    return skip('not a causal capsule')
  const causal = s.snapshot.causal
  const { effect } = causal
  if (!isRec(effect) || effect.kind !== 'count_dose' || !isRec(effect.witness))
    return skip('no count dose')
  const { baseline, readback, doses, magnitude } = effect.witness
  const ledger = Array.isArray(causal.ledger) ? causal.ledger.filter(isRec) : []
  const at = (id: unknown): Rec | undefined => ledger.find(x => x.exchangeId === id)
  const [before, after, probe] = [at(baseline), at(readback), at(causal.probe)]
  if (!before || !after || !probe || !Array.isArray(doses))
    return skip('a cited arm is not in the ledger')
  if (!isRec(magnitude) || typeof magnitude.dose !== 'number' || magnitude.dose < 2)
    return skip('no dose apart from one unit')
  const [path, target] = [str(after.pathAndQuery), str(probe.pathAndQuery)]
  if (path === null || target === null || path.includes('?') || !target.startsWith(`${path}/`))
    return skip('the doses do not act below the counter object')
  if (target.slice(path.length + 1).includes('/')) return skip('the doses act deeper down')

  if (ledger.some(x => x.pathAndQuery === path && x.method !== 'GET'))
    return skip('the round already writes the counter object, which explains any later loss')

  // Every request of the dose operation (its refused controls included) keeps one body, so all still bind to the probe.
  const body = JSON.stringify({ [AMOUNT]: 1, [OTHER]: 2 })
  const stated = ledger.map(x =>
    x.method === probe.method && x.requestBody === probe.requestBody
      ? { ...x, requestBody: body }
      : x,
  )
  const last = Math.max(
    ...ledger.flatMap(x => ORDER_KEYS.map(k => (typeof x[k] === 'number' ? Number(x[k]) : 0))),
  )
  const recordedAt = (x: Rec, n: number): Rec => ({
    ...x,
    ...Object.fromEntries(
      ORDER_KEYS.flatMap((k, i) =>
        typeof x[k] === 'number' ? [[k, last + n * ORDER_KEYS.length + i + 1]] : [],
      ),
    ),
  })
  const headers = isRec(after.requestHeaders) ? after.requestHeaders : {}
  const action: Rec = {
    ...{ ...after, exchangeId: ACTION },
    ...(to === 'counter_object'
      ? { method: 'PATCH' }
      : { method: 'POST', pathAndQuery: `${path}/${ACTION}` }),
    requestHeaders: { ...headers, 'content-type': 'application/json' },
    ...{ requestBody: JSON.stringify(sent(magnitude.dose)), responseBody: '{"ok":true}' },
  }
  const later: Rec = {
    ...after,
    ...{ exchangeId: 'kovo_dm_later_read', responseBody: before.responseBody },
  }
  return done(s, {
    ...s.snapshot,
    causal: { ...causal, ledger: [...stated, recordedAt(action, 0), recordedAt(later, 1)] },
  })
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DM_VARIANTS,
  factories: {
    excuseDoseByUnrelatedNumber: (v: Variant) => (s: FuzzSubject) =>
      dropDoseAfterAction(s, SETTING[v]),
  },
  families: { excuseDoseByUnrelatedNumber: 'r305_dm_dose_unrelated_number' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_DM_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
