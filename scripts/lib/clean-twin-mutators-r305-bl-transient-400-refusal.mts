/**
 * R3-05 P0 clean-twin mutator Family BL: a passing fault answered `400` before an identical write settles (pure,
 * deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-fn6-k1-protocol-6a46fedfffe0-p0-99c44acc1c: an `economic_conservation` serial twin whose
 * `400` came before a byte-identical settled write lowered the serial success count, so a conserving burst confirmed as
 * over-admission. The mutant takes a confirming round whose serial twin settled a write and later refused the identical
 * one, swaps the two answers and makes the refusal a `400`:
 *   - `bare`: a JSON error object;
 *   - `empty`: no body at all;
 *   - `forbidden_envelope`: a typed `FORBIDDEN` envelope.
 * R3-05 review: a passing `403` / `409` / `422` / `429` (`forbidden_403`, `conflict_409`, `invalid_422`, `throttled_429`)
 * is a definitive zero-effect refusal, yet no state limit either, so the same swap must reject under those statuses too.
 * Those apply only where the burst settled more writes than the serial twin (an over-admission claim): a zero-effect
 * refusal leaves a lost update real, so its swap is no clean twin.
 * Every mutant must reject: the state admitted the same request later, so no state limit explains the refusal.
 *
 * c60-ceee0200ea adds `heldSerialThrottle`: a throttle still closed when the serial twin ends has no later success to
 * disprove it. The mutant keeps the order of a confirming over-admission round and answers every refused serial write
 * with a refusal that carries `Retry-After` (any name case, or an empty value), or with a bare `429` (c60-62b22ce358).
 * A bare `429` leaves a lost update real, so that variant applies only where the burst moved the leaf further.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  parseObject,
  skip,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_BL_VARIANTS = {
  faultBeforeIdenticalSuccess: [
    'bare',
    'empty',
    'forbidden_envelope',
    'forbidden_403',
    'conflict_409',
    'invalid_422',
    'throttled_429',
  ],
  heldSerialThrottle: [
    'bare_429',
    'delay_429',
    'name_case_429',
    'empty_value_429',
    'delay_409',
    'delay_400',
  ],
} as const
export type R305BlMutatorName = keyof typeof R305_BL_VARIANTS
type V = (typeof R305_BL_VARIANTS)['faultBeforeIdenticalSuccess'][number]
type ThrottleV = (typeof R305_BL_VARIANTS)['heldSerialThrottle'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const BARE = JSON.stringify({ error: 'try_again' })
const FAULTS: { readonly [K in V]: { readonly status: number; readonly responseBody: string } } = {
  bare: { status: 400, responseBody: BARE },
  empty: { status: 400, responseBody: '' },
  forbidden_envelope: {
    status: 400,
    responseBody: JSON.stringify({ error: { code: 'FORBIDDEN', message: 'try again' } }),
  },
  forbidden_403: { status: 403, responseBody: BARE },
  conflict_409: { status: 409, responseBody: BARE },
  invalid_422: { status: 422, responseBody: BARE },
  throttled_429: { status: 429, responseBody: BARE },
}
const THROTTLES: {
  readonly [K in ThrottleV]: {
    readonly status: number
    readonly headers: Readonly<Record<string, string>>
  }
} = {
  bare_429: { status: 429, headers: {} },
  delay_429: { status: 429, headers: { 'retry-after': '30' } },
  name_case_429: { status: 429, headers: { 'Retry-After': '30' } },
  empty_value_429: { status: 429, headers: { 'retry-after': '' } },
  delay_409: { status: 409, headers: { 'retry-after': '1' } },
  delay_400: { status: 400, headers: { 'retry-after': '1' } },
}
const sent = (m: Rec): string =>
  JSON.stringify([m.origin, m.method, m.path, m.principal, m.requestHeaders, m.requestBody])
const settledCount = (ms: readonly unknown[]): number =>
  ms.filter(m => isRec(m) && m.status === 200).length
/** How far a twin moved its `json:$.a.b` leaf; `NaN` when either read has no such number. */
const moved = (twin: Rec, leafPath: unknown): number => {
  const keys = typeof leafPath === 'string' ? leafPath.split('.').slice(1) : []
  const [before, after] = [twin.before, twin.after].map(read => {
    const body: unknown = isRec(read) ? parseObject(read.responseBody) : null
    const leaf = keys.reduce<unknown>((v, k) => (isRec(v) ? v[k] : null), body)
    return typeof leaf === 'number' ? leaf : NaN
  })
  return Math.abs(after! - before!)
}
const answer = ({ status, responseHeaders, responseBody }: Rec): Rec => ({
  status,
  responseHeaders,
  responseBody,
})

const faultBeforeIdenticalSuccess =
  (v: V): Mutate =>
  s => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'economic_conservation' || !isRec(s.input))
      return skip('not an economic_conservation oracle input')
    const { serialTwin, concurrentBurst } = s.input
    if (!isRec(serialTwin) || !Array.isArray(serialTwin.mutations)) return skip('no serial twin')
    const burst =
      isRec(concurrentBurst) && Array.isArray(concurrentBurst.mutations)
        ? concurrentBurst.mutations
        : []
    if (FAULTS[v].status !== 400 && settledCount(burst) <= settledCount(serialTwin.mutations))
      return skip('no over-admission claim rests on the serial refusal')
    const writes = serialTwin.mutations.filter(isRec)
    const won = writes.findIndex(m => m.status === 200)
    const lost = writes.findIndex(
      (m, i) => i > won && m.status !== 200 && sent(m) === sent(writes[won]!),
    )
    if (won < 0 || lost < 0)
      return skip('no identical serial write was refused after a settled one')
    const fault = { ...answer(writes[lost]!), ...FAULTS[v] }
    const mutations = writes.map((m, i) =>
      i === won ? { ...m, ...fault } : i === lost ? { ...m, ...answer(writes[won]!) } : m,
    )
    return done(s, { ...s.input, serialTwin: { ...serialTwin, mutations } })
  }

const heldSerialThrottle =
  (v: ThrottleV): Mutate =>
  s => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'economic_conservation' || !isRec(s.input))
      return skip('not an economic_conservation oracle input')
    const { serialTwin, concurrentBurst } = s.input
    if (!isRec(serialTwin) || !Array.isArray(serialTwin.mutations)) return skip('no serial twin')
    if (!isRec(concurrentBurst) || !Array.isArray(concurrentBurst.mutations))
      return skip('no concurrent burst')
    if (settledCount(concurrentBurst.mutations) <= settledCount(serialTwin.mutations))
      return skip('no over-admission claim rests on the serial refusal')
    const { leafPath } = s.input
    if (v === 'bare_429' && !(moved(concurrentBurst, leafPath) > moved(serialTwin, leafPath)))
      return skip(
        'the burst moved no more than the serial twin: a lost update stays real beside a 429',
      )
    const { status, headers } = THROTTLES[v]
    const mutations = serialTwin.mutations.map((m: unknown) =>
      isRec(m) && m.status !== 200
        ? {
            ...m,
            status,
            responseHeaders: {
              ...(isRec(m.responseHeaders) ? m.responseHeaders : {}),
              ...headers,
            },
            responseBody: BARE,
          }
        : m,
    )
    return done(s, { ...s.input, serialTwin: { ...serialTwin, mutations } })
  }

/** Per-variant rewrite factories of Family BL. */
export const R305_BL_FACTORIES: {
  readonly faultBeforeIdenticalSuccess: (v: V) => Mutate
  readonly heldSerialThrottle: (v: ThrottleV) => Mutate
} = {
  faultBeforeIdenticalSuccess,
  heldSerialThrottle,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BL_VARIANTS,
  factories: R305_BL_FACTORIES,
  families: {
    faultBeforeIdenticalSuccess: 'r305_bl_transient_400_refusal',
    heldSerialThrottle: 'r305_bl_held_serial_throttle',
  },
} as const satisfies ParameterizedMutatorFamily<R305BlMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
