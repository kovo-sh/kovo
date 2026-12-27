/**
 * FIX-QA-282F178E4-HOST-ORDER-PRIMITIVE: the one host-order comparator for kernel code outside the EvidenceView seal.
 * Pure, sync, zero-I/O leaf: no imports, clock, randomness or mutable state.
 *
 * Completion order (`seq`, a fact-log stamp) and send-time order each miss a straddle: `a` sent before `b` and completed
 * before `b` completed, yet `a` was still in flight when `b` was sent (`a.sent < b.sent < a.done < b.done`). `b` could
 * not have consumed `a`'s response, and a write `a` may land after `b` was served. Host order is proven only by host
 * spans on one clock: `a` strictly precedes `b` iff `a.done < b.sent` (an equal stamp is no order). Fail closed: a
 * malformed or one-sided stamp, or a span against an unstamped arm, never orders. Only an untimed pair (legacy /
 * simulation transcripts: no span on either side, at most a point event's instant) falls back to the caller's legacy
 * custody order (an EvidenceView `order` or a host clock rank), the rule `host-window.ts` applies inside the seal.
 * Raw `seq` / fact-log window comparisons stay banned outside the seal (`scripts/check-host-order-window.ts`).
 */

/** Host span of one exchange on one host clock or counter: sent, then done (`sent <= done`). */
export interface HostSpan {
  readonly sent: number
  readonly done: number
}

/** A host point event (an OOB delivery, a browser trace): one stamp on the host clock. */
export interface HostInstant {
  readonly at: number
}

/**
 * A validated span or instant, `'unstamped'` (no stamp at all) or `'malformed'` (one-sided, negative, non-finite or
 * inverted).
 */
export type HostSpanStamp = HostSpan | HostInstant | 'unstamped' | 'malformed'

/** One compared arm: anything carrying its host span (the caller's legacy order reads the rest). */
export interface HostOrderArm {
  readonly span: HostSpanStamp
}

/**
 * The caller's base custody order (an EvidenceView `order` or a host clock / fact-log rank, never a raw `seq`
 * comparison). Always enforced so a skewed or cross-round span contradicting host custody order fails closed (mirroring
 * `host-window.ts:precedes`), and consulted alone only for an untimed pair. Required: pass `() => false` to order
 * nothing.
 */
export type LegacyHostOrder<T extends HostOrderArm> = (a: T, b: T) => boolean

const stamp = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v) && v >= 0
const absent = (v: unknown): boolean => v === undefined || v === null

/** Validate one exchange's `sent` / `done` stamps (both absent = `'unstamped'`, anything partial = `'malformed'`). */
export function hostSpanOf(sent: unknown, done: unknown): HostSpanStamp {
  if (absent(sent) && absent(done)) return 'unstamped'
  return stamp(sent) && stamp(done) && sent <= done ? Object.freeze({ sent, done }) : 'malformed'
}

/** A host transcript entry: its host clock window (`startedAt` / `endedAt`, ms) sits on the entry or on its step. */
export interface HostClockedEntry {
  readonly exchangeId: string
  readonly startedAt?: number
  readonly endedAt?: number
  readonly step: { readonly method: string; readonly startedAt?: number; readonly endedAt?: number }
}

/** The host clock span of a transcript entry (entry clock if either bound is set, else step; untimed = `'unstamped'`). */
export const clockSpanOf = (e: HostClockedEntry): HostSpanStamp =>
  !absent(e.startedAt) || !absent(e.endedAt)
    ? hostSpanOf(e.startedAt, e.endedAt)
    : hostSpanOf(e.step.startedAt, e.step.endedAt)

/** A host transcript entry or event as a host-order arm: its span plus its host clock stamp (legacy order only). */
export interface ClockArm extends HostOrderArm {
  readonly timestampMs?: number
}

/** The arm of a host transcript entry (its clock window, and its `timestampMs` for a wholly untimed pair). */
export const clockArmOf = (e: HostClockedEntry & { readonly timestampMs?: number }): ClockArm => ({
  span: clockSpanOf(e),
  ...(e.timestampMs === undefined ? {} : { timestampMs: e.timestampMs }),
})

/**
 * Legacy order of an untimed pair, unchanged from the pre-span rule: host clock stamps not reversed (both finite; an
 * equal millisecond keeps the legacy tie, so only spanned pairs get the strict order).
 */
export const legacyClockBefore = (a: ClockArm, b: ClockArm): boolean =>
  stamp(a.timestampMs) && stamp(b.timestampMs) && a.timestampMs <= b.timestampMs

/**
 * QA-55351BC6B: the strict legacy order of an untimed pair (an equal millisecond is no order). Like `legacyClockBefore`,
 * only ever a host-order primitive's legacy / base argument (`scripts/check-host-order-window.ts`), never an order itself.
 */
export const legacyClockStrictlyBefore = (a: ClockArm, b: ClockArm): boolean =>
  legacyClockBefore(a, b) && !legacyClockBefore(b, a)

/** A host point event's instant (absent = `'unstamped'`, anything else invalid = `'malformed'`). */
export function hostInstantOf(at: unknown): HostSpanStamp {
  if (absent(at)) return 'unstamped'
  return stamp(at) ? Object.freeze({ at }) : 'malformed'
}

const stamped = (s: HostSpanStamp): s is HostSpan | HostInstant =>
  s !== null && typeof s === 'object'
const sentOf = (s: HostSpan | HostInstant): number => ('at' in s ? s.at : s.sent)
const doneOf = (s: HostSpan | HostInstant): number => ('at' in s ? s.at : s.done)
/** No span to straddle with: wholly unstamped, or one host instant (its legacy clock stamp is that same instant). */
const untimed = (s: HostSpanStamp): boolean => s === 'unstamped' || (stamped(s) && 'at' in s)

/**
 * `a` provably completed before `b` was sent. The caller's `legacyBefore` custody order must always hold (so a skewed
 * or cross-round span contradicting completion / fact-log / host-clock order fails closed). When both arms are stamped,
 * `a.done < b.sent` (strict; an instant is its own sent and done) must also hold. Both untimed (unstamped, or an
 * instant against an unstamped arm): `legacyBefore` alone suffices. Anything else (a malformed stamp, a span against an
 * unstamped arm) fails closed.
 */
export function strictlyBeforeByHostOrder<T extends HostOrderArm>(
  a: T,
  b: T,
  legacyBefore: LegacyHostOrder<T>,
): boolean {
  if (!legacyBefore(a, b)) return false
  if (stamped(a.span) && stamped(b.span)) return doneOf(a.span) < sentOf(b.span)
  return untimed(a.span) && untimed(b.span)
}

/**
 * Host point event `at` occurred strictly after `source` completed and no later than `target` was sent. A malformed
 * stamp, a mixed stamped/unstamped pair, or a source span still in flight at `at` fails closed; untimed pairs keep
 * `legacyClockBefore`.
 */
export function instantBetweenSpans(source: ClockArm, at: number, target: ClockArm): boolean {
  const mid: ClockArm = { span: hostInstantOf(at), timestampMs: at }
  if (!strictlyBeforeByHostOrder(source, mid, legacyClockBefore)) return false
  if (target.span === 'malformed') return false
  if (stamped(target.span)) {
    if (!stamped(source.span) || at > sentOf(target.span)) return false
  } else if (!untimed(source.span)) {
    return false
  }
  return target.timestampMs === undefined || at <= target.timestampMs
}

/** `mid` lies strictly inside the window: `open` completed before `mid` was sent, and `mid` before `close` was sent. */
export function withinExclusiveHostWindow<T extends HostOrderArm>(
  open: T,
  mid: T,
  close: T,
  legacyBefore: LegacyHostOrder<T>,
): boolean {
  return (
    strictlyBeforeByHostOrder(open, mid, legacyBefore) &&
    strictlyBeforeByHostOrder(mid, close, legacyBefore)
  )
}

/**
 * FIX-QA-08B119959-HOST-ORDER-CONCURRENT-VETO: the tri-state host order of two arms. `'concurrent'` is every pair host
 * custody does not strictly order (an equal host-order rank, an overlapping or straddling span, a malformed or mixed
 * stamp, an arm the base relation cannot place), and it vetoes every strict before / after check: a caller never
 * breaks the tie by array index, citation order or completion order.
 */
export type HostOrderVerdict = 'before' | 'after' | 'concurrent'

/**
 * The caller's base custody relation (a sealed host-order rank / `view.order`, or the transcript position of a wholly
 * unsequenced transcript): `'concurrent'` for an equal rank, `'unordered'` for an arm it cannot place.
 */
export type HostCustodyRelation = 'before' | 'after' | 'concurrent' | 'unordered'

/**
 * `'before'` / `'after'` only when the base custody relation orders the pair and the arms' host spans agree
 * (`strictlyBeforeByHostOrder`: the earlier arm completed before the later one was sent); else `'concurrent'`.
 */
export function compareHostOrder<T extends HostOrderArm>(
  a: T,
  b: T,
  base: (a: T, b: T) => HostCustodyRelation,
): HostOrderVerdict {
  const rel = base(a, b)
  const spans = () => true // the base relation already ordered the pair; only the spans remain to agree
  if (rel === 'before') return strictlyBeforeByHostOrder(a, b, spans) ? 'before' : 'concurrent'
  if (rel === 'after') return strictlyBeforeByHostOrder(b, a, spans) ? 'after' : 'concurrent'
  return 'concurrent'
}

/** Host fact-log completion order of two stamped arms (`null`: an arm the fact log never stamped, so no order). */
export const factLogOrder = (a: number | undefined, b: number | undefined): boolean | null =>
  a === undefined || b === undefined ? null : a < b

/**
 * One host-order domain over impact steps (structurally `impact-step-custody.ts` `OrderDomain`): `own` orders by the
 * sealed host-order rank (`true`: every step placed, `'partial'`: some; an unplaced step is `'unordered'`), `false` by
 * transcript position.
 */
export interface HostRankDomain<S> {
  readonly own: boolean | 'partial'
  readonly rel: (a: S, b: S) => HostCustodyRelation
}

/** An impact step's host wall-clock window (ms). */
export interface ClockedStep {
  readonly id?: string
  readonly startedAt?: number
  readonly endedAt?: number
}

/**
 * The tri-state host order of impact steps: two sequenced steps order only by their sealed host-order rank (an equal
 * rank is `'concurrent'`, whatever their array positions); a pair the rank domain cannot place falls back to transcript
 * position (a wholly or partly unsequenced transcript); and the steps' host clock windows always apply on top
 * (`compareHostOrder`). When a non-empty host `transcript` is supplied, every ordered arm must be uniquely present in
 * it (off-transcript / duplicate-id arms fail closed as `'concurrent'`), and its clock window takes precedence over any
 * cited copy so untimed or edited cited copies never mask a transcript straddle or malformed span. No domain orders
 * nothing.
 */
export function stepHostOrder<S extends ClockedStep>(
  domains: readonly HostRankDomain<S>[],
  transcript?: readonly S[] | null,
): (a: S, b: S) => HostOrderVerdict {
  const rank = domains.find(d => d.own !== false)
  const position = domains.find(d => d.own === false)
  const byId = transcript?.length ? new Map<string, S | 'ambiguous'>() : null
  if (byId) {
    for (const s of transcript!) {
      if (typeof s.id === 'string') byId.set(s.id, byId.has(s.id) ? 'ambiguous' : s)
    }
  }
  const lookup = (s: S): S | 'ambiguous' | 'missing' | null => {
    if (!byId) return null
    if (typeof s.id !== 'string') return 'missing'
    return byId.get(s.id) ?? 'missing'
  }
  const base = (a: S, b: S): HostCustodyRelation => {
    const [ta, tb] = [lookup(a), lookup(b)]
    if (ta === 'missing' || tb === 'missing' || ta === 'ambiguous' || tb === 'ambiguous')
      return 'unordered'
    const rel = rank?.rel(a, b) ?? 'unordered'
    return rel === 'unordered' ? (position?.rel(a, b) ?? 'unordered') : rel
  }
  const spanOf = (s: S): HostSpanStamp => {
    const t = lookup(s)
    if (t === 'ambiguous') return 'malformed'
    return t && t !== 'missing' && (!absent(t.startedAt) || !absent(t.endedAt))
      ? hostSpanOf(t.startedAt, t.endedAt)
      : hostSpanOf(s.startedAt, s.endedAt)
  }
  const arm = (s: S) => ({ s, span: spanOf(s) })
  return (a, b) => compareHostOrder(arm(a), arm(b), (x, y) => base(x.s, y.s))
}
