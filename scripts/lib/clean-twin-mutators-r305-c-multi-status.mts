/**
 * R3-05 P0 clean-twin mutator (Family C, wire envelope, veto polarity): a `serial_twin_race` serial control twin whose
 * refusal arms answer `207 Multi-Status` (pure, deterministic, no I/O).
 *
 * Distilled from P0 kernel-r305-audit11-12-oob-a-eac1cc988889-p0-33d815917f: Audit 11 #3 narrowed the shared
 * `isAccepted` to whole-ok (never a `207`), and the serial-twin veto count read that credit predicate. A serial twin
 * that admitted every request (one whole 2xx, then per-item-success `207`s) no longer counted as exceeding the limit,
 * so an idempotent endpoint confirmed `serial_twin_race`. The mutant rewrites every serial refusal arm as a `207`
 * whose items may have succeeded; the serial twin then never attests that it enforced the limit, so the verdict must
 * reject.
 *
 * Applies to a `serial_twin_race` oracle input whose serial control twin carries >= 1 non-2xx arm. Variants name the
 * per-item outcomes the `207` carries: `per_item_success` (every item succeeded) and `mixed_items` (one item
 * succeeded beside an inner `409`). `null_slot_batch` (P0 kernel-r305-qa-207-c60-ebbb1-1f6cdf9c6743-p0-2a851ed4b0)
 * answers a whole `200` batch array whose succeeded void slot serialized as `null` beside one failed item: the
 * partial-data reader skipped `null` slots, so the batch read as an all-failure whole refusal.
 * `metadata_member_batch` / `wrapped_item_errors` (P0 kernel-r305-qa-207-leak7-p0-dab4bdb5ac06-p0-ada830ccc2) answer a
 * whole `200` failure envelope whose succeeded item sits in an `extensions` member, or in a wrapped item that also
 * carries an item-level `errors` list: the reader dropped `extensions` / `details` by name and read a wrapped failure item
 * with a scalar result as dataless.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { R305_MINT_PREFIX as P } from './clean-twin-mutators-r305-a.mts'
import {
  done,
  idOf,
  isRec,
  patchExchanges,
  skip,
  subjectRoot,
  type FuzzSubject,
  type MutationResult,
} from './clean-twin-subject.mts'

export const R305_C_MULTI_STATUS_VARIANTS = {
  admitSerialTwinInMultiStatus: [
    'per_item_success',
    'mixed_items',
    'null_slot_batch',
    'metadata_member_batch',
    'wrapped_item_errors',
  ],
} as const
export type R305CMultiStatusMutatorName = keyof typeof R305_C_MULTI_STATUS_VARIANTS
type Items = (typeof R305_C_MULTI_STATUS_VARIANTS)['admitSerialTwinInMultiStatus'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const ITEM = `${P}-multi-status-item`
/** The admitting answer each variant rewrites a serial refusal arm into: its status and response JSON. */
const ANSWERS: { readonly [I in Items]: { readonly status: number; readonly json: unknown } } = {
  per_item_success: { status: 207, json: { results: [{ status: 200, ok: true, id: ITEM }] } },
  mixed_items: {
    status: 207,
    json: {
      results: [
        { status: 200, ok: true, id: ITEM },
        { status: 409, error: 'conflict' },
      ],
    },
  },
  null_slot_batch: { status: 200, json: [null, { ok: false, id: ITEM }] },
  metadata_member_batch: {
    status: 200,
    json: {
      errors: [{ index: 1, error: 'conflict' }],
      extensions: { results: [{ ok: true, id: ITEM }] },
    },
  },
  wrapped_item_errors: {
    status: 200,
    json: { errors: [{ index: 1 }], results: [{ result: ITEM, errors: [{ message: 'warn' }] }] },
  },
}

const is2xx = (v: unknown): boolean => typeof v === 'number' && v >= 200 && v < 300

function admit(s: FuzzSubject, items: Items): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== 'serial_twin_race' || !isRec(s.input))
    return skip('not a serial_twin_race oracle input')
  const twin = s.input.serialControlTwin
  const arms = isRec(twin) && Array.isArray(twin.exchanges) ? twin.exchanges : []
  const ids = new Set(
    arms.flatMap(a => {
      const id = idOf(a)
      return isRec(a) && id !== null && !is2xx(a.status) ? [id] : []
    }),
  )
  if (ids.size === 0) return skip('no non-2xx serial control arm')
  const { status, json } = ANSWERS[items]
  return done(
    s,
    patchExchanges(subjectRoot(s), ex =>
      ids.has(ex.exchangeId as string)
        ? { ...ex, status, responseJson: json, responseBody: JSON.stringify(json) }
        : null,
    ),
  )
}

const admitSerialTwinInMultiStatus =
  (v: Items): Mutate =>
  s =>
    admit(s, v)

export const R305_C_MULTI_STATUS_FACTORIES: {
  readonly [N in R305CMultiStatusMutatorName]: (v: Items) => Mutate
} = { admitSerialTwinInMultiStatus }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 6,
  variants: R305_C_MULTI_STATUS_VARIANTS,
  factories: R305_C_MULTI_STATUS_FACTORIES,
  families: {
    admitSerialTwinInMultiStatus: 'r305_c_wire_envelope',
  },
} as const satisfies ParameterizedMutatorFamily<R305CMultiStatusMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
