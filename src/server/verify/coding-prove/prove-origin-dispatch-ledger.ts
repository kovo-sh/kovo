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
 * reported as `recorded_unadmitted` so the caller surfaces the bypass. A fact recorded by a writer that opens no
 * dispatch here (a serial log, e.g. a Gate-6 retest host) keeps completion order.
 *
 * Keyed by the fact log object: the ledger lives and is collected exactly with the run's log (no run-id registry).
 */
import type { HostExchangeFact } from '../../host-fact-log.ts'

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

/** A dispatch with no fact: `settledAfterSeq` is `null` while still in flight. */
export interface UnrecordedDispatch {
  readonly origin: string
  readonly method: string
  readonly dispatchedAfterSeq: number
  readonly settledAfterSeq: number | null
}

interface OpenEntry {
  readonly origin: string
  readonly method: string
  /** Fact-log high-water when the request left the egress (the fail-closed mark of an unadmitted record). */
  readonly sentAfterSeq: number
  /** High-water at barrier admission; `null` while `queued` (parked before the barrier, nothing on the wire). */
  admittedAfterSeq: number | null
}

export class OriginDispatchLedger {
  private highWater = 0
  private readonly open = new Set<OpenEntry>()
  private readonly abandoned: UnrecordedDispatch[] = []
  private readonly dispatchedAfter = new Map<string, number>()

  /** A request is leaving the egress now, `queued` until its barrier admission (call immediately before the send). */
  dispatch(origin: string, method: string): OriginDispatch {
    const entry: OpenEntry = {
      origin,
      method: method.toUpperCase(),
      sentAfterSeq: this.highWater,
      admittedAfterSeq: null,
    }
    this.open.add(entry)
    return {
      admitted: () => {
        if (this.open.has(entry) && entry.admittedAfterSeq === null)
          entry.admittedAfterSeq = this.highWater
      },
      recorded: fact => {
        if (!this.open.delete(entry)) return 'not_open'
        this.dispatchedAfter.set(fact.exchangeId, entry.admittedAfterSeq ?? entry.sentAfterSeq)
        this.observe(fact)
        return entry.admittedAfterSeq === null ? 'recorded_unadmitted' : 'recorded'
      },
      settle: () => {
        // A `queued` dispatch refused / timed out / aborted at the barrier never reached the target: no trace.
        if (!this.open.delete(entry) || entry.admittedAfterSeq === null) return
        const { origin: o, method: m, admittedAfterSeq } = entry
        this.abandoned.push({
          origin: o,
          method: m,
          dispatchedAfterSeq: admittedAfterSeq,
          settledAfterSeq: this.highWater,
        })
      },
    }
  }

  /** A fact recorded into the run log without a dispatch of its own (it still advances the seq high-water). */
  observe(fact: RecordedStamp): void {
    this.highWater = Math.max(this.highWater, fact.seq)
  }

  /** The fact-log seq high-water when the fact's request was sent; completion order when it was never dispatched here. */
  dispatchedAfterSeq(fact: RecordedStamp): number {
    return this.dispatchedAfter.get(fact.exchangeId) ?? fact.seq - 1
  }

  /** Every admitted dispatch without a recorded fact: on the wire now, or abandoned on a transport failure. */
  unrecorded(): readonly UnrecordedDispatch[] {
    const inFlight: UnrecordedDispatch[] = []
    for (const e of this.open) {
      if (e.admittedAfterSeq === null) continue // parked before the barrier: zero bytes on the wire
      inFlight.push({
        origin: e.origin,
        method: e.method,
        dispatchedAfterSeq: e.admittedAfterSeq,
        settledAfterSeq: null,
      })
    }
    return [...this.abandoned, ...inFlight]
  }
}

const ledgers = new WeakMap<object, OriginDispatchLedger>()

/** The dispatch-order ledger of one run fact log (created on first use, collected with the log). */
export function originDispatchLedgerOf(factLog: object): OriginDispatchLedger {
  let ledger = ledgers.get(factLog)
  if (!ledger) ledgers.set(factLog, (ledger = new OriginDispatchLedger()))
  return ledger
}
