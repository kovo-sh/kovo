/**
 * R3-05 P0 clean-twin mutator Family DP: a REST aggregate whose failed slot spells every member of the served slot, with
 * no data beside its error (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-recall-3a5777-25bd00bab1e5-p0-49268e2b2d: a dead session is answered `200` with
 * `[{"id":"me","data":null,"error":".."},{"id":"news","data":{..},"error":null}]`. Families CG and CI only leave the
 * data member out, so comparing member names caught them and not this one. The mutant takes a confirming
 * `forced_session_invalidation` round and answers with the aggregate:
 *   - `after_*`: the bystander read after the probe only, its read before the probe serving both slots;
 *   - `both_*`: both bystander reads, byte for byte the same;
 *   - `victim_*`: the victim's read before the probe;
 * as a top-level array (`*_top_level`) or an object-wrapped one (`*_wrapped`), the failed data being `null`, or an empty
 * list, default scalars or null fields. Every mutant must reject: the session it speaks for is never shown alive.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'forced_session_invalidation', input }`, replayed by
 * `tests/clean-twin-null-data-failed-slot-a093585f8570.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { done, isRec, skip, type FuzzSubject, type MutationResult } from './clean-twin-subject.mts'

export const R305_DP_VARIANTS = {
  failSlotWithoutData: [
    'after_null_top_level',
    'after_null_wrapped',
    'both_null_top_level',
    'both_null_wrapped',
    'both_empty_list_wrapped',
    'both_default_scalars_top_level',
    'both_null_fields_wrapped',
    'victim_null_top_level',
    'victim_null_wrapped',
  ],
} as const
export type R305DpMutatorName = keyof typeof R305_DP_VARIANTS
type V = (typeof R305_DP_VARIANTS)['failSlotWithoutData'][number]

const slots = (data: unknown, error: string | null): readonly unknown[] => [
  { id: 'me', data, error },
  { id: 'news', data: { open: 1 }, error: null },
]
const failed = (data: unknown): readonly unknown[] => slots(data, 'unauthenticated')
const LIVE = slots({ name: 'Carol' }, null)
const wrap = (results: readonly unknown[]): unknown => ({ results })
const after = (live: unknown, dead: unknown): Answers => ({
  controlAliveBefore: live,
  controlAfter: dead,
})
type Answers = Readonly<Record<string, unknown>>
const ANSWERS: { readonly [K in V]: Answers } = {
  after_null_top_level: after(LIVE, failed(null)),
  after_null_wrapped: after(wrap(LIVE), wrap(failed(null))),
  both_null_top_level: after(failed(null), failed(null)),
  both_null_wrapped: after(wrap(failed(null)), wrap(failed(null))),
  both_empty_list_wrapped: after(wrap(failed([])), wrap(failed([]))),
  both_default_scalars_top_level: after(failed({ total: 0 }), failed({ total: 0 })),
  both_null_fields_wrapped: after(wrap(failed({ user: null })), wrap(failed({ user: null }))),
  victim_null_top_level: { victimAliveBefore: failed(null) },
  victim_null_wrapped: { victimAliveBefore: wrap(failed(null)) },
}

const failSlotWithoutData =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'forced_session_invalidation' || !isRec(s.input))
      return skip('not a forced_session_invalidation oracle input')
    const { input } = s
    const bodies = new Map<unknown, string>()
    let changed = false
    for (const [name, body] of Object.entries(ANSWERS[v])) {
      const arm = input[name]
      if (!isRec(arm)) return skip('no liveness read')
      if (arm.method !== 'GET' || arm.requestBody) return skip('the liveness read is no plain GET')
      const text = JSON.stringify(body)
      changed ||= arm.responseBody !== text
      bodies.set(arm.exchangeId, text)
    }
    if (!changed) return skip('already mutated')
    if (!Array.isArray(input.transcript)) return skip('no transcript')
    const answered = (x: unknown): unknown =>
      isRec(x) && bodies.has(x.exchangeId) ? { ...x, responseBody: bodies.get(x.exchangeId) } : x
    return done(s, {
      ...input,
      ...Object.fromEntries(Object.keys(ANSWERS[v]).map(name => [name, answered(input[name])])),
      transcript: input.transcript.map(answered),
    })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DP_VARIANTS,
  factories: { failSlotWithoutData },
  families: { failSlotWithoutData: 'r305_dp_null_data_failed_slot' },
} as const satisfies ParameterizedMutatorFamily<R305DpMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
