/**
 * Run-scoped dispatch-order ledger beside the run `HostFactLog` (layer `verify`). The fact log stamps `seq` when a
 * response LANDS, so a sibling worker's mutation sent inside a proof window but answered after the readback (or never
 * answered before the proof is minted) is invisible to a completion-ordered window. The live egress opens one dispatch
 * here when a request leaves the host and closes it when the response is recorded; every mark is the fact-log seq
 * high-water at send time, so it shares the fact log's own clock.
 *
 * The origin-quiesce window reads it (fail closed): a recorded fact counts from its dispatch mark, and a dispatch that is
 * still in flight or was abandoned without a fact (transport failure: it may still have committed) counts too. A fact
 * recorded by a writer that opens no dispatch here (a serial log, e.g. a Gate-6 retest host) keeps completion order.
 *
 * Keyed by the fact log object: the ledger lives and is collected exactly with the run's log (no run-id registry).
 */
import type { HostExchangeFact } from '../../host-fact-log.ts'

type RecordedStamp = Pick<HostExchangeFact, 'exchangeId' | 'seq'>

/** One request on the wire: closed by `recorded` (its fact landed), then `settle` (always, in a `finally`). */
export interface OriginDispatch {
  recorded(fact: RecordedStamp): void
  /** Idempotent; a dispatch never recorded is retained as abandoned (it may have committed on the target). */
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
  readonly dispatchedAfterSeq: number
}

export class OriginDispatchLedger {
  private highWater = 0
  private readonly open = new Set<OpenEntry>()
  private readonly abandoned: UnrecordedDispatch[] = []
  private readonly dispatchedAfter = new Map<string, number>()

  /** A request is leaving the host now (call immediately before the wire send). */
  dispatch(origin: string, method: string): OriginDispatch {
    const entry: OpenEntry = {
      origin,
      method: method.toUpperCase(),
      dispatchedAfterSeq: this.highWater,
    }
    this.open.add(entry)
    return {
      recorded: fact => {
        if (!this.open.delete(entry)) return
        this.dispatchedAfter.set(fact.exchangeId, entry.dispatchedAfterSeq)
        this.observe(fact)
      },
      settle: () => {
        if (this.open.delete(entry))
          this.abandoned.push({ ...entry, settledAfterSeq: this.highWater })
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

  /** Every dispatch without a recorded fact: still in flight, or abandoned on a transport failure. */
  unrecorded(): readonly UnrecordedDispatch[] {
    const inFlight = [...this.open].map(e => ({ ...e, settledAfterSeq: null }))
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
