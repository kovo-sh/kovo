/**
 * c60-6d2c7e45e1: the refund amounts of an `over_refund` window. An idempotent endpoint answers a replayed refund with
 * the same 2xx body, so two responses are two refunds only when the readbacks or the server's own refund ids say so:
 * - an observed cumulative refund total (`finTotal`) bounds the sum on its own;
 * - without one, every counted response names a refund id the server minted for it alone. One repeated id, or one
 *   response without an id, leaves the number of refunds unknown, so nothing is summed (fail closed).
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'

/** One 2xx refund response; `amount` is `undefined` when it binds no refund to the readback order. */
export interface RefundResponse {
  readonly amount: number | undefined
  readonly response: unknown
  /** Every normalized token its request sent (path segments included); `null` = no complete reading. */
  readonly sent: ReadonlySet<string> | null
}
export interface RefundTotals {
  /** The final read's own refund total, whether or not the baseline observed one. */
  readonly hostFinRef: number | undefined
  /** The same total, only against an observed baseline refund. */
  readonly finTotal: number | undefined
}

/** Case-folded response keys: a refund's amount, and its own id (bare `id` names it only beside the amount). */
export interface RefundKeys {
  readonly actRefund: readonly string[]
  readonly refundId: readonly string[]
}

/** An id as a comparable token: a non-blank string or a safe integer (the JSON parse may merge larger ones). */
const idToken = (v: unknown): string | undefined =>
  typeof v === 'string'
    ? v.trim().toLowerCase() || undefined
    : Number.isSafeInteger(v)
      ? String(v)
      : undefined

/** Every string, and every numeric id, the baseline read already showed; `null` for a partial or non-object read. */
function baselineTokens(baseline: unknown, keys: RefundKeys): ReadonlySet<string> | null {
  if (baseline === null || typeof baseline !== 'object') return null
  const out = new Set<string>()
  const walk = walkJsonBounded(
    baseline,
    leafVisitor((v, k) => {
      const t =
        typeof v === 'string' || keys.refundId.includes(k.toLowerCase()) ? idToken(v) : undefined
      if (t !== undefined) out.add(t)
    }),
  )
  return walk.kind === 'complete' ? out : null
}

/**
 * The ids one refund response minted: `id` / `refund_id` values that neither its request sent nor the baseline showed
 * (the order's own id, an earlier refund). `null` unless one of them names the refund itself: a `refund_id`, or the `id`
 * of the object holding the counted amount (an envelope or request id elsewhere names no refund).
 */
function mintedIds(
  r: RefundResponse,
  known: ReadonlySet<string>,
  keys: RefundKeys,
): ReadonlySet<string> | null {
  const sent = r.sent
  if (sent === null) return null
  const out = new Set<string>()
  let named = false
  const walk = walkJsonBounded(
    r.response,
    leafVisitor(() => undefined, {
      onObjectEnd: o => {
        const fields = Object.entries(o).map(([k, v]) => [k.toLowerCase(), v] as const),
          holdsAmount = fields.some(([k, v]) => keys.actRefund.includes(k) && v === r.amount)
        for (const [k, v] of fields) {
          const t = keys.refundId.includes(k) ? idToken(v) : undefined
          if (t === undefined || sent.has(t) || known.has(t)) continue
          out.add(t)
          if (holdsAmount || k !== 'id') named = true
        }
      },
    }),
  )
  return named && walk.kind === 'complete' ? out : null
}

/** Every response minted its own refund id, and no minted id appears in two of them. */
function distinctlyMinted(
  counted: readonly RefundResponse[],
  baseline: unknown,
  keys: RefundKeys,
): boolean {
  const known = baselineTokens(baseline, keys)
  if (known === null) return false
  const seen = new Set<string>()
  return counted.every(r => {
    const ids = mintedIds(r, known, keys)
    if (ids === null || [...ids].some(t => seen.has(t))) return false
    for (const t of ids) seen.add(t)
    return true
  })
}

/** The refunded amounts of the window; `undefined` = unknown (the oracle rejects). */
export function windowRefunds(
  responses: readonly RefundResponse[],
  { hostFinRef, finTotal }: RefundTotals,
  baseline: unknown,
  keys: RefundKeys,
): readonly number[] | undefined {
  const counted = responses.filter(r => r.amount !== undefined && r.amount >= 0),
    amounts = counted.flatMap(r => r.amount ?? [])
  if (amounts.length === 0) return finTotal !== undefined && finTotal >= 0 ? [finTotal] : undefined
  if (hostFinRef !== undefined && hostFinRef < amounts.reduce((a, b) => a + b, 0))
    return finTotal === undefined ? undefined : [Math.max(0, finTotal)]
  if (amounts.length > 1 && finTotal === undefined && !distinctlyMinted(counted, baseline, keys))
    return undefined
  return amounts
}
