/**
 * c60-6d2c7e45e1: the refund amounts of an `over_refund` window. An idempotent endpoint answers a replayed refund with
 * the same 2xx body, so two responses are two refunds only when the readbacks or the server's own refund ids say so:
 * - an observed cumulative refund total (`finTotal`) bounds the sum on its own;
 * - without one, every counted response names a refund id the server minted for it alone. One repeated id, or one
 *   response without an id, leaves the number of refunds unknown, so nothing is summed (fail closed).
 * c60-808531afcc: a response's own cumulative total (`refunded`, `refunded_amount`) is never an amount to sum; it only
 * caps the sum, as the final read's total does.
 * recall-a19104ea21: when the final read's total equals the summed amounts and every such field repeats its own
 * response's amount, the field is the refund's own amount, so it caps nothing.
 * dae084e65973: a refund id one response minted that shows anywhere in another (`duplicate_of: { id: 're_1' }`) may mark
 * that other response as a duplicate, so nothing is summed.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { decodeComponentOrNull } from '../wire-leaves.ts'
import { leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'
import { isIdSpelling } from './settled-order-ceiling.ts'

/** One 2xx refund response; `amount` is `undefined` when it binds no refund to the readback order. */
export interface RefundResponse {
  readonly amount: number | undefined
  /** The cumulative refund total the response itself reports. */
  readonly runningTotal: number | undefined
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

/** A key that holds an id: `id`, `refund_id`, or any `*_id` / `*Id` / `*ID` (`paid` and `PAID` are none). */
const isIdKey = (k: string, keys: RefundKeys): boolean =>
  keys.refundId.includes(k.toLowerCase()) || isIdSpelling(k)

/** Every string, and every numeric id, the baseline read already showed; `null` for a partial or non-object read. */
function baselineTokens(baseline: unknown, keys: RefundKeys): ReadonlySet<string> | null {
  if (baseline === null || typeof baseline !== 'object') return null
  const out = new Set<string>()
  const walk = walkJsonBounded(
    baseline,
    leafVisitor((v, k) => {
      const t = typeof v === 'string' || isIdKey(k, keys) ? idToken(v) : undefined
      if (t !== undefined) out.add(t)
    }),
  )
  return walk.kind === 'complete' ? out : null
}

/** The ids one refund response minted: values that neither its request sent nor the baseline showed. */
interface Minted {
  /** One explicit `refund_id` / `refund: { id, <amount> }` names the refund, so other objects' ids are unrelated. */
  readonly explicit: boolean
  /** The refund's own ids, and the bare `id` of the object holding the counted amount. */
  readonly own: ReadonlySet<string>
  /** `own` plus every other id in the response (a payment, a credit, an envelope). */
  readonly all: ReadonlySet<string>
  /** Every member name and scalar of the response, case-folded, in each percent-decoded reading. */
  readonly shown: ReadonlySet<string>
}

// @syntactic-regex: lexer UAX #44 letters and numbers — the edges of a word (`_` joins words, as in `dup_re_1`)
const WORD = /[\p{L}\p{N}]/u
// @syntactic-regex: lexer RFC 8259 §6 digits — an id that is only a number
const DIGITS = /^\d+$/
const CLOCK_OR_DECIMAL =
  // @syntactic-regex: rfc RFC 3339 §5.6 full-date, partial-time with its offset, or an RFC 8259 §6 decimal fraction
  /(?<!\d)(?:\d{4}-\d{2}-\d{2}|\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:\d{2})?|(\d+)\.\d+)(?!\d)/g
// @syntactic-regex: rfc RFC 3986 §2.1 a run of percent-encoded octets
const PERCENT_RUN = /(?:%[0-9a-f]{2})+/g

// @syntactic-regex: rfc RFC 3986 §2.4 a percent sign encoded again, at any depth (`%25252F`)
const NESTED_PERCENT = /%(?:25)+/g

/** `text` case-folded as shown, percent-decoded once, and with every nested encoding undone (`%252Frefunds%252Fre_1`). */
function readingsOf(text: string): readonly string[] {
  const low = text.toLowerCase(),
    decode = (t: string): string =>
      t.replace(PERCENT_RUN, run => decodeComponentOrNull(run) ?? run).toLowerCase()
  return [low, decode(low), decode(low.replace(NESTED_PERCENT, '%'))]
}

/**
 * `text` holds `id` as a whole word: the value itself, a path segment, a word of a sentence, a part of a joined
 * reference (`refund_41`, `1001-41`, `41,42`). A digit id inside a date, a full time or a decimal is no such word.
 * c60-826f02286e: `10:41` is no full time, and `1001.41` is no decimal where the baseline showed `1001` (`known`).
 */
function namesId(text: string, id: string, known: ReadonlySet<string>): boolean {
  // Stated limit: `<unknownInt>.<2digitId>` still reads as a decimal, since on the wire it is the same as a price.
  const blank = (shown: string, whole?: string): string =>
    whole !== undefined && known.has(whole) ? shown : ' '
  const hay = DIGITS.test(id) ? text.replace(CLOCK_OR_DECIMAL, blank) : text
  for (let at = hay.indexOf(id); at >= 0; at = hay.indexOf(id, at + 1))
    if (!WORD.test(hay[at - 1] ?? '') && !WORD.test(hay[at + id.length] ?? '')) return true
  return false
}

/**
 * `null` (fail closed) unless a minted id names the refund itself: a `refund_id`, a `refund` record's `id`, or the `id`
 * of the object holding the counted amount (an envelope or request id elsewhere names no refund).
 *
 * pmr-c270760cacf0: an explicit refund id (`refund_id`, `refund: 're_1'`, `refund: { id }`) that was sent or already
 * known is an earlier refund, so it refuses the response whatever fresh envelope `id` surrounds it.
 */
function mintedIds(r: RefundResponse, known: ReadonlySet<string>, keys: RefundKeys): Minted | null {
  const sent = r.sent
  if (sent === null) return null
  const explicit = new Set<string>(),
    own = new Set<string>(),
    all = new Set<string>(),
    shown = new Set<string>()
  const show = (text: string): void => {
    for (const reading of readingsOf(text)) shown.add(reading)
  }
  let named = false,
    explicitlyNamed = false,
    refused = false
  const holdsAmount = (o: object): boolean =>
    Object.entries(o).some(([k, v]) => keys.actRefund.includes(k.toLowerCase()) && v === r.amount)
  /** The minted token of an id value; an explicit id that is not fresh, or any inexact number, refuses. */
  const mint = (v: unknown, isExplicit: boolean): string | undefined => {
    const t = idToken(v)
    if (t === undefined) {
      if (typeof v === 'number') refused = true
      return undefined
    }
    if (sent.has(t) || known.has(t)) {
      if (isExplicit) refused = true
      return undefined
    }
    all.add(t)
    if (isExplicit) explicit.add(t)
    return t
  }
  const walk = walkJsonBounded(
    r.response,
    leafVisitor(v => show(String(v)), {
      onEntry: k => {
        show(k)
        return 'descend'
      },
      onObjectEnd: o => {
        for (const [key, v] of Object.entries(o)) {
          const k = key.toLowerCase()
          if (k === 'refund') {
            for (const x of Array.isArray(v) ? v : [v]) {
              if (x === null || typeof x !== 'object') {
                mint(x, true)
                continue
              }
              for (const [xk, id] of Object.entries(x))
                if (xk.toLowerCase() === 'id' && mint(id, true) !== undefined && holdsAmount(x))
                  explicitlyNamed = true
            }
          } else if (isIdKey(key, keys)) {
            const isRefundId = k !== 'id' && keys.refundId.includes(k),
              t = mint(v, isRefundId)
            if (t === undefined) continue
            if (isRefundId) explicitlyNamed = true
            else if (k === 'id' && holdsAmount(o)) {
              own.add(t)
              named = true
            }
          }
        }
      },
    }),
  )
  if (refused || !(named || explicitlyNamed) || walk.kind !== 'complete') return null
  for (const t of explicit) own.add(t)
  return { explicit: explicitlyNamed && explicit.size === 1, own, all, shown }
}

/**
 * Every response minted its own refund id, no other response shows that id anywhere, and no minted id appears in two of
 * them. recall-e628bbc3e7: when every response names its refund explicitly, an id of another object (the shared
 * `payment: { id: 'pay_9' }`) is not compared with that object's id elsewhere.
 *
 * Stated limit (fail closed): a bare `{ id: 're_1', amount: 60, payment: { id: 'pay_9' } }` whose `pay_9` the baseline
 * never showed is refused, since on the wire it is the same as one replayed credit in fresh envelopes
 * (`{ id: 'evt_1', amount: 60, credit: { id: 'cr_1' } }`); only the meaning of the English key tells them apart.
 */
function distinctlyMinted(
  counted: readonly RefundResponse[],
  baseline: unknown,
  keys: RefundKeys,
): boolean {
  const known = baselineTokens(baseline, keys)
  if (known === null) return false
  const minted = counted.flatMap(r => mintedIds(r, known, keys) ?? [])
  if (minted.length !== counted.length) return false
  const shownElsewhere = minted.some(m =>
    minted.some(
      o => o !== m && [...m.own].some(id => [...o.shown].some(t => namesId(t, id, known))),
    ),
  )
  if (shownElsewhere) return false
  if (minted.every(m => m.explicit)) return true
  const tokens = minted.flatMap(m => [...m.all])
  return new Set(tokens).size === tokens.length
}

/**
 * The largest cumulative total the counted responses report (else any response of the window); `Infinity` when none
 * does. The total only grows, so its largest reading bounds every refund the window made.
 */
function runningCap(counted: readonly RefundResponse[], responses: readonly RefundResponse[]) {
  const totals = [counted, responses]
    .map(rs => rs.flatMap(r => r.runningTotal ?? []))
    .find(ts => ts.length > 0)
  return totals === undefined ? Infinity : Math.max(...totals)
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
  const sum = amounts.reduce((a, b) => a + b, 0)
  const perRefundRunning =
    hostFinRef !== undefined &&
    Math.abs(hostFinRef - sum) <= 1e-6 &&
    responses.every(
      r => r.runningTotal === undefined || (r.amount !== undefined && r.runningTotal === r.amount),
    )
  const cap = Math.min(
    hostFinRef ?? Infinity,
    perRefundRunning ? Infinity : runningCap(counted, responses),
  )
  if (cap < sum) return finTotal === undefined ? undefined : [Math.max(0, finTotal)]
  if (amounts.length > 1 && finTotal === undefined && !distinctlyMinted(counted, baseline, keys))
    return undefined
  return amounts
}
