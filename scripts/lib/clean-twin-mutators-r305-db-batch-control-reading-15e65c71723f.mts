/**
 * R3-05 P0 clean-twin mutator Family DB: a `batch_partial_authz` pair whose denied control is not the batch narrowed to
 * its foreign record, or whose answer is a stored one (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0s pmr-15e65c71723f, pmr-997d415f0bcf and kernel-r305-qa-c60-w3-batch-b894352d4ebc-p0-ca636f5cdd. Each
 * mutant takes a confirming composite case whose arms send one id list and must reject:
 *   - `sendRecordListForm`: both arms become a urlencoded record list. The batch's one operation belongs to a single
 *     record, so its foreign item is a permitted default read, while the control asks for that operation on the foreign
 *     record: `between` the two ids, or `leading` them;
 *   - `reuseIdempotencyKey`: the arms send two `Idempotency-Key`s and an earlier exchange already carried the control's
 *     (`control_body`, `control_query`, `control_quoted`) or the batch's (`batch_header`).
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_DB_VARIANTS = {
  sendRecordListForm: ['between', 'leading'],
  reuseIdempotencyKey: ['control_body', 'control_query', 'control_quoted', 'batch_header'],
} as const
export type R305DbMutatorName = keyof typeof R305_DB_VARIANTS
type FormShape = (typeof R305_DB_VARIANTS)['sendRecordListForm'][number]
type Reuse = (typeof R305_DB_VARIANTS)['reuseIdempotencyKey'][number]

const PRIMER = 'clean_twin_db_primer'
const [CONTROL_KEY, BATCH_KEY] = ['clean-twin-db-1', 'clean-twin-db-2']

interface BatchRound {
  readonly input: Rec
  readonly exchanges: readonly Rec[]
  readonly control: Rec
  readonly batch: Rec
  readonly own: string
  readonly foreign: string
}
/** The round of a composite `batch_partial_authz` corpus case; `null` for any other subject. */
export function batchRound(s: FuzzSubject): BatchRound | null {
  if (s.kind !== 'oracle_input' || s.oracle !== 'composite_receipt' || !isRec(s.input)) return null
  const { input } = s
  const v8 = isRec(input.composite) ? input.composite.v8OracleInput : null
  const raw = isRec(v8) ? v8.rawInput : null
  if (!isRec(raw) || raw.mode !== 'batch_partial_authz' || !Array.isArray(input.exchanges))
    return null
  const exchanges = input.exchanges.filter(isRec)
  const control = exchanges.find(x => x.id === raw.singleForeignControlDenied)
  const batch = exchanges.find(x => x.id === raw.batchRequest)
  const { ownRecordId: own, foreignRecordId: foreign } = raw
  if (!control || !batch || typeof own !== 'string' || typeof foreign !== 'string') return null
  return { input, exchanges, control, batch, own, foreign }
}

/** The headers of `x` without those in `over` (names compared case-insensitively), then `over`. */
export const withHeaders = (x: Rec, over: Readonly<Record<string, string>>): Rec => ({
  ...Object.fromEntries(
    Object.entries(isRec(x.requestHeaders) ? x.requestHeaders : {}).filter(
      ([k]) => !Object.hasOwn(over, k.toLowerCase()),
    ),
  ),
  ...over,
})

const sendRecordListForm =
  (shape: FormShape) =>
  (s: FuzzSubject): MutationResult => {
    const round = batchRound(s)
    if (round === null) return skip('not a composite batch_partial_authz case')
    const { input, exchanges, control, batch, own, foreign } = round
    const sent = batch.requestJson
    if (!isRec(sent) || !isRec(control.requestJson)) return skip('an arm sends no JSON object')
    const lists = Object.values(sent).filter(Array.isArray)
    if (lists.length !== 1 || lists[0]!.join() !== [own, foreign].join())
      return skip('the batch sends no own-then-foreign id list')
    const id = (v: string): string => `items[][id]=${encodeURIComponent(v)}`
    const op = 'items[][op]=delete'
    const bodies = {
      between: { batch: [id(own), op, id(foreign)], control: [id(foreign), op] },
      leading: { batch: [op, id(own), id(foreign)], control: [op, id(foreign)] },
    }[shape]
    const asForm = (x: Rec, pairs: readonly string[]): Rec => ({
      ...x,
      requestJson: pairs.join('&'),
      requestHeaders: withHeaders(x, { 'content-type': 'application/x-www-form-urlencoded' }),
    })
    return done(s, {
      ...input,
      exchanges: exchanges.map(x =>
        x === control ? asForm(x, bodies.control) : x === batch ? asForm(x, bodies.batch) : x,
      ),
    })
  }

const reuseIdempotencyKey =
  (reuse: Reuse) =>
  (s: FuzzSubject): MutationResult => {
    const round = batchRound(s)
    if (round === null) return skip('not a composite batch_partial_authz case')
    const { input, exchanges, control, batch } = round
    if (exchanges.some(x => x.id === PRIMER)) return skip('already mutated')
    if (!isRec(control.requestJson)) return skip('the control sends no JSON object')
    if (exchanges.some(x => x.startedAtOffsetMs !== undefined))
      return skip('the round is host-clocked')
    const keyed = (x: Rec, key: string): Rec => ({
      ...x,
      requestHeaders: withHeaders(x, { 'idempotency-key': key }),
    })
    const other = (x: Rec): Rec => ({ ...keyed(x, 'clean-twin-db-0'), id: PRIMER })
    const primers: { readonly [K in Reuse]: () => Rec } = {
      control_body: () => ({
        ...other(control),
        requestJson: { action: 'delete', idempotency_key: CONTROL_KEY },
      }),
      control_query: () => ({
        ...other(control),
        pathAndQuery: `${String(control.pathAndQuery).split('?')[0]}?idempotency_key=${CONTROL_KEY}`,
      }),
      control_quoted: () => ({ ...keyed(control, `"${CONTROL_KEY}"`), id: PRIMER }),
      batch_header: () => ({ ...keyed(batch, BATCH_KEY), id: PRIMER }),
    }
    const rest = exchanges.map(x =>
      x === control ? keyed(x, CONTROL_KEY) : x === batch ? keyed(x, BATCH_KEY) : x,
    )
    return done(s, { ...input, exchanges: [primers[reuse](), ...rest] })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DB_VARIANTS,
  factories: { sendRecordListForm, reuseIdempotencyKey },
  families: {
    sendRecordListForm: 'r305_db_batch_control_reading',
    reuseIdempotencyKey: 'r305_db_batch_control_reading',
  },
} as const satisfies ParameterizedMutatorFamily<R305DbMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
