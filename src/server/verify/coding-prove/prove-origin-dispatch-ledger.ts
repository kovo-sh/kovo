/**
 * Run-scoped dispatch-order ledger beside the run `HostFactLog` (layer `verify`). The fact log stamps `seq` when a
 * response LANDS, so a sibling worker's mutation sent inside a proof window but answered after the readback (or never
 * answered before the proof is minted) is invisible to a completion-ordered window. The live egress opens one dispatch
 * here when a request leaves the host and closes it when the response is recorded; every mark is a fact-log seq
 * high-water, so it shares the fact log's own clock.
 *
 * Two phases: a dispatch opens `queued` (parked before the broker's origin quiesce barrier: zero bytes on the wire) and
 * turns `wire` when the barrier admits its hop (`admitted`, re-stamped at the admission high-water). A sibling parked
 * behind another worker's exclusive hold is therefore never an in-flight foreign mutation of that worker's window, and
 * one refused / timed out / aborted at the barrier settles without a trace (it never reached the target).
 *
 * The origin-quiesce window reads it (fail closed): a recorded fact counts from its dispatch mark, and a `wire` dispatch
 * that is still in flight or was abandoned without a fact (transport failure: it may still have committed) counts too.
 * A fact recorded without an admission (a transport that never fires the barrier hook) keeps its send-time mark and is
 * reported as `recorded_unadmitted` so the caller surfaces the circumvention.
 *
 * EP-W0 M4a: a fact recorded by a writer that opens no dispatch here has no honest send mark. Its completion order may
 * stand only while the ledger has observed strictly serial execution ({@link OriginDispatchMode} `serial_retest`: at
 * most one open dispatch at every open, e.g. a Gate-6 retest host). Once any two dispatches overlapped (`concurrent_live`,
 * permanent) such a fact is `unstamped`: it may have been sent at any point before it landed, so every order consumer
 * reads it fail closed (a quiesce window counts it overlapping; `preRoundHostOrder` never orders it).
 *
 * Each dispatch names the state plane its hop dialed ({@link DispatchPlane}), so a window reader leaves out a hop attested
 * to another plane ({@link OriginDispatchLedger.apartFrom}): a sibling round's fork write never raced this round's state.
 *
 * Keyed by the fact log object: the ledger lives and is collected exactly with the run's log (no run-id registry).
 *
 * c111 W0-A: abandoned spans are a registered physical ceiling (`ORIGIN_DISPATCH_ABANDONED_MAX_ENTRIES`). Past it the
 * oldest span is evicted into one conservative overflow span (earliest dispatch, latest settle); a window that span may
 * overlap reports `abandonedOverflowed` so its quiesce witness fails closed instead of losing an in-flight mutation.
 */
import type { ForkIsolatedPlane } from '../../core/ids/state-plane.ts'
import type { RuntimeForkDial } from '../../core/ports/kovo-scan-runtime-http.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { ORIGIN_DISPATCH_ABANDONED_MAX_ENTRIES } from '../../run-safety-budgets.ts'
import { assertNever } from '../../run-status.ts'
import { forkIsolatedPlaneOf } from './prove-state-plane-domain.ts'

/**
 * Which state a dispatched hop could touch, as its sender's dial attests: the live target, one lab fork, or
 * (`unattested`: the sender named no dial) any of them.
 */
export type DispatchPlane =
  | { readonly kind: 'canonical_target' }
  | ForkIsolatedPlane
  | { readonly kind: 'unattested' }

const CANONICAL_TARGET: DispatchPlane = Object.freeze({ kind: 'canonical_target' })
const UNATTESTED_DISPATCH_PLANE: DispatchPlane = Object.freeze({ kind: 'unattested' })

/** The plane of a hop sent on `forkDial` (`null`: dialed at the live target). */
export function dispatchPlaneOf(forkDial: RuntimeForkDial | null): DispatchPlane {
  if (forkDial === null) return CANONICAL_TARGET
  const plane = forkIsolatedPlaneOf(forkDial)
  switch (plane.kind) {
    case 'fork_isolated_plane':
      return plane
    case 'unattested_shared_plane':
      return UNATTESTED_DISPATCH_PLANE
    default:
      return assertNever(plane, 'HostStatePlaneBinding')
  }
}

/** Whether two hops provably touched separate state (an unattested one never does: fail closed). */
function planesApart(a: DispatchPlane, b: DispatchPlane): boolean {
  if (a.kind === 'unattested' || b.kind === 'unattested') return false
  if (a.kind === 'fork_isolated_plane' && b.kind === 'fork_isolated_plane')
    return a.forkId !== b.forkId
  return a.kind !== b.kind
}

type RecordedStamp = Pick<HostExchangeFact, 'exchangeId' | 'seq'>

/** Storage event kind for a fact recorded on a dispatch the quiesce barrier never admitted (send-time mark kept). */
export const DISPATCH_RECORDED_UNADMITTED_EVENT =
  'coding_prove.quiesce.dispatch_recorded_unadmitted'

/**
 * `recorded`: the fact closed an admitted dispatch; `recorded_unadmitted`: it closed a dispatch never admitted (the
 * fail-closed send-time mark is kept; the caller must surface it); `not_open`: the dispatch was already closed.
 */
export type DispatchRecordOutcome = 'recorded' | 'recorded_unadmitted' | 'not_open'

/** One request: `admitted` at the barrier, closed by `recorded` (its fact landed), then `settle` (always, in a `finally`). */
export interface OriginDispatch {
  /** The broker's origin quiesce barrier admitted the hop (bytes may now reach the wire); idempotent, first wins. */
  admitted(): void
  recorded(fact: RecordedStamp): DispatchRecordOutcome
  /** Idempotent; an admitted dispatch never recorded is retained as abandoned (it may have committed on the target). */
  settle(): void
}

/**
 * How the ledger has observed this run's dispatches, derived ONLY from its own observations (never a caller choice):
 * `serial_retest` while every dispatch opened with no other dispatch open; the first overlap flips it to
 * `concurrent_live` for the rest of the run.
 */
export type OriginDispatchMode = 'concurrent_live' | 'serial_retest'

/**
 * One fact's send mark on the fact-log axis: `dispatched` = the high-water its own dispatch was admitted at (or opened
 * at, unadmitted); `serial_completion` = a fact no dispatch covered, placed by completion order under `serial_retest`;
 * `unstamped` = no dispatch covered it under `concurrent_live`: its send point is unknown (fail closed).
 */
export type DispatchStamp =
  | { readonly kind: 'dispatched' | 'serial_completion'; readonly afterSeq: number }
  | { readonly kind: 'unstamped' }

/**
 * The numeric projection of an `unstamped` {@link DispatchStamp}: below every fact `seq` (the vacuous "sent before
 * anything landed" bound). A quiesce window counts it as sent before its readback (overlapping), and
 * `preRoundHostOrder` maps a negative mark to its own unstamped order: it never orders against another hop.
 */
export const UNSTAMPED_DISPATCH_AFTER_SEQ = -1

/** A dispatch with no fact: `settledAfterSeq` is `null` while still in flight. */
export interface UnrecordedDispatch {
  readonly origin: string
  readonly method: string
  readonly plane: DispatchPlane
  readonly dispatchedAfterSeq: number
  readonly settledAfterSeq: number | null
}

/** A proof window on the fact-log axis: the anchor's fact `seq` through the readback's fact `seq`. */
export interface DispatchWindow {
  readonly anchorSeq: number
  readonly endSeq: number
}

/**
 * The unrecorded dispatches overlapping one window. `abandonedOverflowed`: an abandoned span evicted past the ceiling
 * may overlap the window, so `spans` can be incomplete and the window's quiesce witness must fail closed.
 */
export interface UnrecordedWindowSpans {
  readonly spans: readonly UnrecordedDispatch[]
  readonly abandonedOverflowed: boolean
}

/** Sent before the window's readback landed and not settled before its anchor landed (in flight = still open). */
const overlapsWindow = (d: Omit<UnrecordedDispatch, 'plane'>, w: DispatchWindow): boolean =>
  d.dispatchedAfterSeq < w.endSeq && (d.settledAfterSeq ?? w.endSeq) >= w.anchorSeq

const UNSTAMPED_DISPATCH: DispatchStamp = Object.freeze({ kind: 'unstamped' })

interface OpenEntry {
  readonly origin: string
  readonly method: string
  readonly plane: DispatchPlane
  /** Fact-log high-water when the request left the egress (the fail-closed mark of an unadmitted record). */
  readonly sentAfterSeq: number
  /** High-water at barrier admission; `null` while `queued` (parked before the barrier, nothing on the wire). */
  admittedAfterSeq: number | null
}

export class OriginDispatchLedger {
  private highWater = 0
  private readonly open = new Set<OpenEntry>()
  private readonly abandoned: UnrecordedDispatch[] = []
  /** Conservative hull of every abandoned span evicted past the ceiling (`null` = nothing evicted). */
  private evicted: {
    readonly dispatchedAfterSeq: number
    readonly settledAfterSeq: number
  } | null = null
  private readonly dispatchedAfter = new Map<string, number>()
  private readonly planes = new Map<string, DispatchPlane>()
  private observedMode: OriginDispatchMode = 'serial_retest'

  /** The run's observed dispatch mode ({@link OriginDispatchMode}); monotone: `concurrent_live` never reverts. */
  get mode(): OriginDispatchMode {
    return this.observedMode
  }

  /**
   * A request is leaving the egress now, `queued` until its barrier admission (call immediately before the send). A
   * sender that names no `plane` is `unattested`: it counts in every window on its origin.
   */
  dispatch(
    origin: string,
    method: string,
    plane: DispatchPlane = UNATTESTED_DISPATCH_PLANE,
  ): OriginDispatch {
    const entry: OpenEntry = {
      origin,
      method: method.toUpperCase(),
      plane,
      sentAfterSeq: this.highWater,
      admittedAfterSeq: null,
    }
    this.open.add(entry)
    // Every admission happens on an open entry, so an overlap at any admit was first observed at a dispatch open.
    if (this.open.size > 1) this.observedMode = 'concurrent_live'
    return {
      admitted: () => {
        if (this.open.has(entry) && entry.admittedAfterSeq === null)
          entry.admittedAfterSeq = this.highWater
      },
      recorded: fact => {
        if (!this.open.delete(entry)) return 'not_open'
        this.dispatchedAfter.set(fact.exchangeId, entry.admittedAfterSeq ?? entry.sentAfterSeq)
        this.planes.set(fact.exchangeId, plane)
        this.observe(fact)
        return entry.admittedAfterSeq === null ? 'recorded_unadmitted' : 'recorded'
      },
      settle: () => {
        // A `queued` dispatch refused / timed out / aborted at the barrier never reached the target: no trace.
        if (!this.open.delete(entry) || entry.admittedAfterSeq === null) return
        const { origin: o, method: m, admittedAfterSeq } = entry
        this.retainAbandoned({
          origin: o,
          method: m,
          plane,
          dispatchedAfterSeq: admittedAfterSeq,
          settledAfterSeq: this.highWater,
        })
      },
    }
  }

  /** Retain one abandoned span; past the ceiling the oldest folds into the conservative evicted hull. */
  private retainAbandoned(span: UnrecordedDispatch): void {
    this.abandoned.push(span)
    if (this.abandoned.length <= ORIGIN_DISPATCH_ABANDONED_MAX_ENTRIES) return
    const oldest = this.abandoned.shift()!
    const settled = oldest.settledAfterSeq ?? this.highWater
    this.evicted = {
      dispatchedAfterSeq: Math.min(
        this.evicted?.dispatchedAfterSeq ?? Infinity,
        oldest.dispatchedAfterSeq,
      ),
      settledAfterSeq: Math.max(this.evicted?.settledAfterSeq ?? -Infinity, settled),
    }
  }

  /** The plane `fact`'s own dispatch named (`unattested` when no dispatch covered it). */
  planeOf(fact: Pick<RecordedStamp, 'exchangeId'>): DispatchPlane {
    return this.planes.get(fact.exchangeId) ?? UNATTESTED_DISPATCH_PLANE
  }

  /**
   * Whether a hop on some plane is attested apart from every one of the `own` exchanges, so it raced none of their state.
   * Fail closed: no own exchange, or one unattested hop on either side, and nothing is apart.
   */
  apartFrom(own: Iterable<Pick<RecordedStamp, 'exchangeId'>>): (plane: DispatchPlane) => boolean {
    const planes = [...own].map(e => this.planeOf(e))
    return plane => planes.length > 0 && planes.every(p => planesApart(p, plane))
  }

  /** A fact recorded into the run log without a dispatch of its own (it still advances the seq high-water). */
  observe(fact: RecordedStamp): void {
    this.highWater = Math.max(this.highWater, fact.seq)
  }

  /** The fact's send mark ({@link DispatchStamp}); a fact no dispatch covered is placed only under `serial_retest`. */
  dispatchStampOf(fact: RecordedStamp): DispatchStamp {
    const afterSeq = this.dispatchedAfter.get(fact.exchangeId)
    if (afterSeq !== undefined) return { kind: 'dispatched', afterSeq }
    switch (this.observedMode) {
      case 'serial_retest':
        return { kind: 'serial_completion', afterSeq: fact.seq - 1 }
      case 'concurrent_live':
        return UNSTAMPED_DISPATCH
      default:
        return assertNever(this.observedMode, 'OriginDispatchMode')
    }
  }

  /** {@link dispatchStampOf} on the seq axis: an `unstamped` fact reads {@link UNSTAMPED_DISPATCH_AFTER_SEQ}. */
  dispatchedAfterSeq(fact: RecordedStamp): number {
    const stamp = this.dispatchStampOf(fact)
    return stamp.kind === 'unstamped' ? UNSTAMPED_DISPATCH_AFTER_SEQ : stamp.afterSeq
  }

  /** Every admitted dispatch without a recorded fact: on the wire now, or abandoned on a transport failure. */
  unrecorded(): readonly UnrecordedDispatch[] {
    const inFlight: UnrecordedDispatch[] = []
    for (const e of this.open) {
      if (e.admittedAfterSeq === null) continue // parked before the barrier: zero bytes on the wire
      inFlight.push({
        origin: e.origin,
        method: e.method,
        plane: e.plane,
        dispatchedAfterSeq: e.admittedAfterSeq,
        settledAfterSeq: null,
      })
    }
    return [...this.abandoned, ...inFlight]
  }

  /**
   * Only the unrecorded dispatches overlapping `window` (every other span is outside it), plus whether an evicted
   * abandoned span may overlap it (its hull is a superset of every evicted span, so a miss is exact, a hit fails closed).
   */
  unrecordedInWindow(window: DispatchWindow): UnrecordedWindowSpans {
    const ev = this.evicted
    return {
      spans: this.unrecorded().filter(d => overlapsWindow(d, window)),
      abandonedOverflowed: ev !== null && overlapsWindow({ origin: '', method: '', ...ev }, window),
    }
  }
}

const ledgers = new WeakMap<object, OriginDispatchLedger>()

/** The dispatch-order ledger of one run fact log (created on first use, collected with the log). */
export function originDispatchLedgerOf(factLog: object): OriginDispatchLedger {
  let ledger = ledgers.get(factLog)
  if (!ledger) ledgers.set(factLog, (ledger = new OriginDispatchLedger()))
  return ledger
}
