/**
 * First-order quotient rounds over an in-process target (no socket), settled on the real kernel, and the X1 hash-layout
 * clean-twin tally (`tests/lkd-w0c-quotient-hardening.test.ts`). The tally is a pure function of a seed range apart from
 * the production CSPRNG draw and mint, so X1 splits its seeds over a `ModuleWorkerPool`.
 */
import { hash } from 'node:crypto'
import type { OrderEpochId } from '../../src/server/core/ports/kernel-host-ports.ts'
import { unicodeTokens } from '../../src/server/core/text/unicode-tokens.ts'
import {
  settleQueryDifferentialRound,
  type FirstOrderQueryDiffRound,
  type QueryDiffExchange,
  type RandomizedQueryDiffRound,
} from '../../src/server/kernel/causal/adapters/observational-quotient-adapter.ts'
import type {
  QuotientCanary,
  StoredPolarity,
} from '../../src/server/kernel/causal/effects/observational-quotient-effect.ts'
import { drawFirstOrderSchedule } from '../../src/server/verify/coding-prove/preparations/query-differential.ts'
import { mintBooleanOperands } from '../../src/server/verify/coding-prove/prove-byte-parity.ts'

const EPOCH = 'lkd-w0c-round' as OrderEpochId
export const BASE = '7'
export interface Reply {
  readonly status: number
  readonly body: string
}
/** One target: the reply to `q`, `n` = the 0-based request index. */
export type Target = (q: string, n: number) => Reply
type Minted = ReturnType<typeof mintBooleanOperands>

const operand = (m: Minted, p: StoredPolarity): string =>
  `${BASE} ${m.aValue} ${p === 'true' ? m.bEqualValue : m.bUnequalValue}`
const canaryOf = (m: Minted): QuotientCanary => {
  const [t, f] = [unicodeTokens(m.bEqualValue), unicodeTokens(m.bUnequalValue)]
  const words = [...new Set(t.filter((w, i) => w !== f[i]))]
  return { kind: 'host_minted', value: words.join(' '), entropyBits: m.entropyBits }
}
/** `a = a` holds, `a = b` does not: what an evaluating target reads in an operand. */
export const evaluates = (q: string): boolean => {
  const w = q.split(' ')
  return w.length === 1 || w[1] === w[2]
}

function client(target: Target) {
  const used = new Set<string>()
  let [order, n] = [0, 0]
  return {
    mint: (): Minted => mintBooleanOperands(used, 'numeric', p => `h:${p}`),
    send: (q: string): QueryDiffExchange => {
      const startOrder = order++
      const { status, body } = target(q, n)
      const span = { orderEpochId: EPOCH, startOrder, endOrder: order++ }
      return {
        exchangeId: `x${n++}`,
        origin: 'http://127.0.0.1:9',
        method: 'GET',
        pathAndQuery: `/items?q=${encodeURIComponent(q)}`,
        status,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: body,
        stamp: { kind: 'stamped', span },
      }
    },
  }
}

export function screenRound(target: Target): FirstOrderQueryDiffRound {
  const { mint, send } = client(target)
  const [m1, m2] = [mint(), mint()]
  const [base_1, base_2] = [send(BASE), send(BASE)]
  const [true_1, false_1] = [send(operand(m1, 'true')), send(operand(m1, 'false'))]
  const [false_2, true_2] = [send(operand(m2, 'false')), send(operand(m2, 'true'))]
  return {
    vulnClass: 'sqli_boolean',
    arms: { base_1, base_2, true_1, false_1, true_2, false_2 },
    roundCanaries: { round_1: canaryOf(m1), round_2: canaryOf(m2) },
  }
}

export function scheduleRound(
  target: Target,
  schedule: readonly StoredPolarity[] = drawFirstOrderSchedule(),
): RandomizedQueryDiffRound {
  const { mint, send } = client(target)
  const pairs = Array.from({ length: schedule.length / 2 }, mint)
  const baselines = [send(BASE), send(BASE)] as const
  return {
    vulnClass: 'sqli_boolean',
    order: 'randomized_pairs',
    scheduleCustody: 'host_randomized',
    baselines,
    injected: schedule.map((polarity, i) => ({
      polarity,
      arm: send(operand(pairs[Math.floor(i / 2)]!, polarity)),
    })),
    pairCanaries: pairs.map(canaryOf),
  }
}

export const rows = (hit: boolean, noise = ''): string =>
  JSON.stringify({ items: hit ? [{ id: 7, title: 'plan' }] : [], ...(noise ? { rid: noise } : {}) })
export const bit = (seed: number, q: string): boolean =>
  (hash('sha256', `${seed}:${q}`, 'buffer')[0]! & 1) === 1
export const code = (r: Parameters<typeof settleQueryDifferentialRound>[0]): string =>
  settleQueryDifferentialRound(r).reasonCode

/** The seeds `[from, to)` of one X1 chunk. */
export interface TwinRange {
  readonly from: number
  readonly to: number
}
export interface TwinTally {
  /** Twins judged. */
  readonly judged: number
  /** Twins the randomized schedule confirmed (each one is a false positive). */
  readonly confirmed: number
  /** Twins only the schedule's entropy floor stopped on the two-pair screen. */
  readonly screened: number
}

/** Each seed's noisy hash-layout (even) or hash-status (odd) clean twin, on the screen and on a fresh schedule. */
export function hashLayoutTwinTally({ from, to }: TwinRange): TwinTally {
  let [judged, confirmed, screened] = [0, 0, 0]
  for (let seed = from; seed < to; seed += 1) {
    // The page variant is a hash of the query (the baseline reads variant A); every reply carries its own request id.
    const baseline = bit(seed, BASE)
    const twin: Target = (q, n) => {
      const variantA = bit(seed, q) === baseline
      const rid = `r${seed}x${n}`
      return seed % 2 === 0 || variantA
        ? { status: 200, body: rows(variantA, rid) }
        : { status: 404, body: rows(false, rid) }
    }
    if (code(screenRound(twin)) === 'schedule_entropy_too_low') screened += 1
    if (settleQueryDifferentialRound(scheduleRound(twin)).confirmed) confirmed += 1
    judged += 1
  }
  return { judged, confirmed, screened }
}
