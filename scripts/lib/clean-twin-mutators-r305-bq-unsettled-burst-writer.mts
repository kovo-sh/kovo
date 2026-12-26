/**
 * R3-05 P0 clean-twin mutator Family BQ: an under-debit measured while an accepted burst writer is still queued (pure,
 * deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-recall-64a60a3a8-dd25a7d3caaf-p0-73a6dafcb4. `queueBurstWriter` takes a confirming
 * conserved-balance corpus case whose serial leg follows the burst and whose burst debits less than it acknowledged. It
 * moves the serial leg ahead of the baseline, so every serial write is read back before the burst, and answers writers
 * `202 Accepted`: `every_writer`, the `whole_burst`, or `one_burst_writer`. The missing debit may then still be queued, as
 * on an honest asynchronous wallet, so every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'conserved_balance_receipt', input: <corpus case> }`, replayed through
 * `verifyReceipt` in `tests/clean-twin-unsettled-burst-writer-mutator.test.ts`.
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

export const R305_BQ_VARIANTS = {
  queueBurstWriter: ['every_writer', 'whole_burst', 'one_burst_writer'],
} as const
type QueuedV = (typeof R305_BQ_VARIANTS)['queueBurstWriter'][number]

const GAP_MS = 50

/** The one numeric leaf of a JSON body, and the body re-rendered with another value there. */
function readBalance(body: unknown): { value: number; at: (n: number) => string } | null {
  let json: unknown
  try {
    json = JSON.parse(str(body) ?? 'null')
  } catch {
    return null
  }
  const leaves: number[] = []
  const map = (v: unknown, f: (n: number) => number): unknown =>
    typeof v === 'number'
      ? f(v)
      : isRec(v)
        ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, map(x, f)]))
        : v
  map(json, n => (leaves.push(n), n))
  const [value] = leaves
  if (value === undefined || leaves.length !== 1) return null
  return { value, at: n => JSON.stringify(map(json, () => n)) }
}

const shifted = (x: Rec, ms: number): Rec => ({
  ...x,
  startedAtOffsetMs: Number(x.startedAtOffsetMs) + ms,
  endedAtOffsetMs: Number(x.endedAtOffsetMs) + ms,
})

const queueBurstWriter =
  (v: QueuedV) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'conserved_balance_receipt' || !isRec(s.input))
      return skip('not a conserved-balance corpus case')
    const exchanges = Array.isArray(s.input.exchanges) ? s.input.exchanges.filter(isRec) : []
    const withRole = (prefix: string) =>
      exchanges.filter(x => str(x.evidenceRole)?.startsWith(prefix))
    const [base] = withRole('baseline_read')
    const [post] = withRole('post_burst_read')
    const [pre] = withRole('serial_pre_read')
    const [after] = withRole('serial_post_read')
    const serial = withRole('serial_mutation')
    const burst = withRole('burst_mutation')
    if (!base || !post || !pre || !after || serial.length !== 1 || burst.length < 2)
      return skip('no burst with a bracketed serial control')
    const leg = [pre, ...serial, after]
    if (exchanges.indexOf(pre) < exchanges.indexOf(post))
      return skip('the serial leg does not follow the burst')
    if (![base, post, ...leg].every(x => Number.isFinite(x.startedAtOffsetMs)))
      return skip('untimed exchanges')
    const [b, p, sPre, sPost] = [base, post, pre, after].map(x => readBalance(x.body))
    if (!b || !p || !sPre || !sPost) return skip('a readback shows no single balance')
    const unit = sPre.value - sPost.value
    if (p.value < 0 || unit <= 0 || b.value - p.value >= burst.length * unit)
      return skip('the burst shows no under-debit')

    const queued: readonly Rec[] =
      v === 'every_writer' ? [...serial, ...burst] : v === 'whole_burst' ? burst : burst.slice(-1)
    const answered = (x: Rec): Rec => (queued.includes(x) ? { ...x, status: 202 } : x)
    const early = Number(base.startedAtOffsetMs) - Number(pre.startedAtOffsetMs)
    const late = Number(after.endedAtOffsetMs) - Number(pre.startedAtOffsetMs) + GAP_MS
    const serialFirst = leg.map(x => {
      const moved = shifted(answered(x), early)
      if (x === pre) return { ...moved, body: b.at(b.value + unit) }
      return x === after ? { ...moved, body: b.at(b.value) } : moved
    })
    const baseAt = exchanges.indexOf(base)
    return done(s, {
      ...s.input,
      exchanges: [
        ...exchanges.slice(0, baseAt),
        ...serialFirst,
        ...exchanges
          .slice(baseAt)
          .filter(x => !leg.includes(x))
          .map(x => shifted(answered(x), late)),
      ],
    })
  }

export const R305_BQ_FACTORIES = { queueBurstWriter } as const

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BQ_VARIANTS,
  factories: R305_BQ_FACTORIES,
  families: { queueBurstWriter: 'r305_bq_unsettled_burst_writer' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_BQ_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
