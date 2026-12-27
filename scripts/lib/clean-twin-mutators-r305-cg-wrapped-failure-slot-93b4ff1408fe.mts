/**
 * R3-05 P0 clean-twin mutator Family CG: a global expiry the bystander's list read reports as a failure slot inside an
 * object-wrapped array (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 pmr-93b4ff1408fe: a gateway answers a dead session `200` with `{"results":[{"code":401,"error":..}]}`.
 * The slot holds a member beside its error, so it read as a row and the expiry confirmed as an actor-caused logout. The
 * mutant takes a confirming `forced_session_invalidation` round whose bystander read is a plain `GET` and swaps the body
 * of its read after the probe:
 *   - `coded_slot` / `indexed_slot`: one failure slot with a status code / an item index;
 *   - `identified_slots`: a REST aggregate whose every slot names its part beside the failure
 *     (P0 kernel-r305-qa-recall-3a5777-25bd00bab1e5-p0-2af9d2d7f8);
 *   - `all_slots_failed`: every slot failed;
 *   - `no_row_beside_row`: a failure slot lacking the members of the healthy row beside it;
 *   - `case_variant_slot`: a slot with every member of the healthy row and a case-variant failure member;
 *   - `beside_healthy_array`: a coded slot in one array while another array of the same body holds a healthy row;
 *   - `nested_list` / `nested_record` / `keyed_parts`: the failure one record deeper (R3-05 review);
 *   - `combined_payload` / `combined_list` / `combined_status`: a combined read whose slot holds the failure in its own
 *     record (c60-203906f340);
 *   - `same_skeleton`: the live read's exact skeleton with only its status and flag scalars degraded.
 * The last four also give the read before the probe its live twin ({@link LIVE_BODY}).
 * Every mutant must reject: no bystander session is shown to have survived.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'forced_session_invalidation', input }`, replayed by
 * `tests/clean-twin-wrapped-failure-slot-93b4ff1408fe.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { done, isRec, skip, type FuzzSubject, type MutationResult } from './clean-twin-subject.mts'

export const R305_CG_VARIANTS = {
  expireBystanderInWrappedSlot: [
    'coded_slot',
    'indexed_slot',
    'identified_slots',
    'all_slots_failed',
    'no_row_beside_row',
    'case_variant_slot',
    'beside_healthy_array',
    'nested_list',
    'nested_record',
    'keyed_parts',
    'combined_payload',
    'combined_list',
    'combined_status',
    'same_skeleton',
  ],
} as const
export type R305CgMutatorName = keyof typeof R305_CG_VARIANTS
type V = (typeof R305_CG_VARIANTS)['expireBystanderInWrappedSlot'][number]

const ERROR = 'unauthenticated'
const ROW = { id: 'row-1', name: 'nightly' }
const CODED = { code: 401, error: ERROR }
const EXPIRED_BODY: { readonly [K in V]: unknown } = {
  coded_slot: { results: [CODED] },
  indexed_slot: { results: [{ index: 0, error: ERROR }] },
  identified_slots: {
    results: [
      { id: 'feed', error: ERROR },
      { id: 'jobs', error: ERROR },
    ],
  },
  all_slots_failed: { results: [CODED, { ...CODED, index: 1 }] },
  no_row_beside_row: { results: [ROW, { index: 1, error: ERROR }] },
  case_variant_slot: { results: [ROW, { ...ROW, Error: ERROR }] },
  beside_healthy_array: { links: [ROW], results: [CODED] },
  nested_list: { data: { results: [CODED] } },
  nested_record: { data: CODED },
  keyed_parts: { feed: CODED, jobs: CODED },
  combined_payload: { parts: [{ id: 'me', payload: CODED }] },
  combined_list: [{ id: 'me', body: CODED }],
  combined_status: { responses: [{ id: '1', status: 401, body: CODED }] },
  same_skeleton: { responses: [{ id: '1', status: 401, body: { authenticated: false } }] },
}
/** What the same read served the live bystander before the probe, where the seed's own body has another skeleton. */
const LIVE_BODY: { readonly [K in V]?: unknown } = {
  combined_payload: { parts: [{ id: 'me', payload: ROW }] },
  combined_list: [{ id: 'me', body: ROW }],
  combined_status: { responses: [{ id: '1', status: 200, body: ROW }] },
  same_skeleton: { responses: [{ id: '1', status: 200, body: { authenticated: true } }] },
}

const expireBystanderInWrappedSlot =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'forced_session_invalidation' || !isRec(s.input))
      return skip('not a forced_session_invalidation oracle input')
    const { controlAliveBefore, controlAfter, transcript } = s.input
    if (!isRec(controlAliveBefore) || !isRec(controlAfter) || !Array.isArray(transcript))
      return skip('no bystander read')
    if (controlAfter.method !== 'GET' || controlAfter.requestBody)
      return skip('the bystander read is no plain GET')
    const responseBody = JSON.stringify(EXPIRED_BODY[v])
    if (controlAfter.responseBody === responseBody) return skip('already mutated')
    const live = LIVE_BODY[v]
    const bodies = new Map<unknown, unknown>([
      [
        controlAliveBefore.exchangeId,
        live === undefined ? controlAliveBefore.responseBody : JSON.stringify(live),
      ],
      [controlAfter.exchangeId, responseBody],
    ])
    const answered = (x: unknown): unknown =>
      isRec(x) && bodies.has(x.exchangeId) ? { ...x, responseBody: bodies.get(x.exchangeId) } : x
    return done(s, {
      ...s.input,
      controlAliveBefore: answered(controlAliveBefore),
      controlAfter: answered(controlAfter),
      transcript: transcript.map(answered),
    })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CG_VARIANTS,
  factories: { expireBystanderInWrappedSlot },
  families: { expireBystanderInWrappedSlot: 'r305_cg_wrapped_failure_slot' },
} as const satisfies ParameterizedMutatorFamily<R305CgMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
