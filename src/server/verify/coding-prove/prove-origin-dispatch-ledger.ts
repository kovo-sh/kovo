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
 * Keyed by the fact log object: the ledger lives and is collected exactly with the run's log (no run-id registry).
 *
 * Every dispatch names the universe it reached (the live target or one lab fork). A window reads only the mutations of
 * its own universes ({@link DispatchUniverses}): a write on a sibling fork never touched its state. A fact no dispatch
 * covered attests no universe, so it counts in every window (fail closed).
 *
 * A sign-in of the host stands here too ({@link UnrecordedDispatch.sentBy}). Nobody records its writes one by one, so it
 * always ends without a fact. Two questions are asked of the unrecorded dispatches, each by a method of its own: did
 * somebody change the app ({@link OriginDispatchLedger.unrecordedInWindow}: requests and sign-ins), and may the script
 * have written content ({@link OriginDispatchLedger.unansweredRequestsInWindow}: requests only).
 *
 * A retest's ledger also holds the requests its run sends meanwhile ({@link OriginDispatchLedger.mirrorRequestsTo}). Their
 * facts land in the run's log, so here each one ends without a fact, whether or not the app answered it.
 *
 * c111 W0-A: abandoned spans of either kind are a registered physical ceiling (`ORIGIN_DISPATCH_ABANDONED_MAX_ENTRIES`),
 * so sign-ins never push a request out. Past it the oldest span of the kind is evicted into its universe's one conservative
 * overflow span (earliest dispatch, latest settle); a window that span may overlap reports `abandonedOverflowed`,
 * so its quiesce witness fails closed instead of losing an in-flight mutation.
 */
import {
  CANONICAL_UNIVERSE,
  type EgressUniverse,
  exchangeUniverseIdOf,
} from '../../core/ids/exchange-universe.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { ORIGIN_DISPATCH_ABANDONED_MAX_ENTRIES } from '../../run-safety-budgets.ts'
import { assertNever } from '../../run-status.ts'
import type { SignInEnd } from '../../boundary/auth/sign-in-marks.ts'
import type { RoundDbUniverse } from './prove-fork-round-ledger.ts'

type RecordedStamp = Pick<HostExchangeFact, 'exchangeId' | 'seq'>

/** Storage event kind for a fact recorded on a dispatch the quiesce barrier never admitted (send-time mark kept). */
export const DISPATCH_RECORDED_UNADMITTED_EVENT =
  'coding_prove.quiesce.dispatch_recorded_unadmitted'

/**
 * `recorded`: the fact closed an admitted dispatch; `recorded_unadmitted`: it closed a dispatch never admitted (the
 * fail-closed send-time mark is kept; the caller must surface it); `not_open`: the dispatch was already closed.
 */
export type DispatchRecordOutcome = 'recorded' | 'recorded_unadmitted' | 'not_open'

/**
 * One exchange's place on the ledger's one step counter, shared by every round of the run: the step it was admitted to the
 * wire (its send, when no barrier admitted it) and the step its response had landed. `a.runDoneOrder < b.runSentOrder`
 * iff the host held `a`'s response before it let `b` go, also within one millisecond.
 */
export interface RunHostOrder {
  readonly runSentOrder: number
  readonly runDoneOrder: number
}

/** One request: `admitted` at the barrier, closed by `recorded` (its fact landed), then `settle` (always, in a `finally`). */
export interface OriginDispatch {
  /** The broker's origin quiesce barrier admitted the hop (bytes may now reach the wire); idempotent, first wins. */
  admitted(): void
  /** The response is in the host's hands (call before its fact is recorded, which carries the order); first call wins. */
  landed(): RunHostOrder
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

/** The universes one proof window's state lives in; `any`: not host-attested, so every universe's mutations count. */
export type DispatchUniverses =
  | { readonly kind: 'only'; readonly ids: ReadonlySet<string> }
  | { readonly kind: 'any' }

export const ANY_UNIVERSE: DispatchUniverses = Object.freeze({ kind: 'any' })

/** Whether state in universe `id` is part of `universes` (`any` includes every one). */
export const includesUniverse = (universes: DispatchUniverses, id: string): boolean =>
  universes.kind === 'any' || universes.ids.has(id)

/** Whether every universe of the window is a lab fork (no live-target or unattested state in it). */
export const onForksOnly = (universes: DispatchUniverses): boolean =>
  universes.kind === 'only' && !universes.ids.has(CANONICAL_UNIVERSE)

/** The universe a DB bracket's rows are read in (`none`: a fork no bracket may read, never narrowed). */
export function dbDispatchUniversesOf(db: RoundDbUniverse): DispatchUniverses {
  switch (db.kind) {
    case 'canonical':
      return { kind: 'only', ids: new Set([CANONICAL_UNIVERSE]) }
    case 'probe_fork':
      return { kind: 'only', ids: new Set([db.forkId]) }
    case 'none':
      return ANY_UNIVERSE
    default:
      return assertNever(db, 'RoundDbUniverse')
  }
}

/** Whose sign-in it is: the round of this run whose script asked for it (its session), or anybody else. */
export type SignInOwner =
  | { readonly kind: 'round'; readonly session: string }
  | { readonly kind: 'somebody_else' }

/** What an unrecorded dispatch is: a request (it may carry the script's content), or a sign-in of the host (it carries none). */
export type DispatchSender =
  | { readonly kind: 'request' }
  | { readonly kind: 'sign_in'; readonly owner: SignInOwner }

const A_REQUEST: DispatchSender = Object.freeze({ kind: 'request' })

/** A sign-in is a series of writes that nobody lists one by one: one dispatch stands for all of them. */
const SIGN_IN_METHOD = 'POST'

/** A dispatch with no fact: `settledAfterSeq` is `null` while still in flight. */
export interface UnrecordedDispatch {
  /** The universe it reached (`exchangeUniverseIdOf`). */
  readonly universe: string
  readonly origin: string
  readonly method: string
  readonly sentBy: DispatchSender
  readonly dispatchedAfterSeq: number
  readonly settledAfterSeq: number | null
  /**
   * The ledger step since which it certainly writes nothing ({@link OriginDispatchLedger.placeOf}). `null` while still in
   * flight, and for good once it ended without an answer: the app may apply it at any time after.
   */
  readonly endedAtStep: number | null
}

/** The two recorded reads that bracket a proof's state: open from the send of `first` until `last` has landed. */
export interface ReadWindow {
  readonly first: RecordedStamp
  readonly last: RecordedStamp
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

type DispatchSpan = Pick<UnrecordedDispatch, 'dispatchedAfterSeq' | 'settledAfterSeq'>

/** Sent before the window's readback landed and not settled before its anchor landed (in flight = still open). */
const overlapsWindow = (d: DispatchSpan, w: DispatchWindow): boolean =>
  d.dispatchedAfterSeq < w.endSeq && (d.settledAfterSeq ?? w.endSeq) >= w.anchorSeq

const UNSTAMPED_DISPATCH: DispatchStamp = Object.freeze({ kind: 'unstamped' })

interface OpenEntry {
  readonly universe: string
  readonly origin: string
  readonly method: string
  readonly sentBy: DispatchSender
  /** Fact-log high-water when the request left the egress (the fail-closed mark of an unadmitted record). */
  readonly sentAfterSeq: number
  /** High-water at barrier admission; `null` while `queued` (parked before the barrier, nothing on the wire). */
  admittedAfterSeq: number | null
  /** The ledger step of the admission; of the send while `queued`. */
  sentAtStep: number
  /** Set once its response landed. */
  order: RunHostOrder | null
  /** The same request on the lists of the retests that hear this ledger. */
  readonly mirrors: MirroredRequest[]
}

/** A request of another ledger's run, as this one lists it: no fact ever records it here. */
interface MirroredRequest {
  admitted(): void
  /** `reached`: the app answered it, so it was on the wire even if no barrier ever admitted it. */
  settle(end: 'reached' | 'unknown'): void
}

/** The abandoned spans of one {@link DispatchSender} kind, up to the ceiling. */
class AbandonedSpans {
  readonly kept: UnrecordedDispatch[] = []
  /** Per universe, the conservative hull of every span evicted past the ceiling. */
  readonly #evicted = new Map<
    string,
    { readonly dispatchedAfterSeq: number; readonly settledAfterSeq: number }
  >()

  /** Retain one span that settled at `settledAfterSeq`; past the ceiling the oldest folds into its universe's hull. */
  retain(span: UnrecordedDispatch & { readonly settledAfterSeq: number }): void {
    this.kept.push(span)
    if (this.kept.length <= ORIGIN_DISPATCH_ABANDONED_MAX_ENTRIES) return
    const oldest = this.kept.shift()!
    const settled = oldest.settledAfterSeq ?? span.settledAfterSeq
    const hull = this.#evicted.get(oldest.universe)
    this.#evicted.set(oldest.universe, {
      dispatchedAfterSeq: Math.min(hull?.dispatchedAfterSeq ?? Infinity, oldest.dispatchedAfterSeq),
      settledAfterSeq: Math.max(hull?.settledAfterSeq ?? -Infinity, settled),
    })
  }

  /** Whether an evicted span may overlap `window` (the hull holds every evicted span: a miss is exact, a hit fails closed). */
  overflowedInto(window: DispatchWindow, universes: DispatchUniverses): boolean {
    return [...this.#evicted].some(
      ([id, hull]) => includesUniverse(universes, id) && overlapsWindow(hull, window),
    )
  }
}

export class OriginDispatchLedger {
  private highWater = 0
  /** Counts sends, admissions and ends in the order they happen. Marks on the seq axis tie while no answer lands. */
  private step = 0
  private readonly open = new Set<OpenEntry>()
  /** The ledgers of the retests that hear this run's requests now. */
  private readonly listeners = new Set<OriginDispatchLedger>()
  private readonly abandoned: Readonly<Record<DispatchSender['kind'], AbandonedSpans>> = {
    request: new AbandonedSpans(),
    sign_in: new AbandonedSpans(),
  }
  /** Each covered fact's send mark, on both axes, and the universe its dispatch reached. */
  private readonly dispatched = new Map<
    string,
    { readonly afterSeq: number; readonly atStep: number; readonly universe: string }
  >()
  private observedMode: OriginDispatchMode = 'serial_retest'
  /** Recorded facts whose exchange the app never finished ({@link leftUnfinished}): fact id to `seq`. */
  private readonly unfinished = new Map<string, number>()

  /** The run's observed dispatch mode ({@link OriginDispatchMode}); monotone: `concurrent_live` never reverts. */
  get mode(): OriginDispatchMode {
    return this.observedMode
  }

  /** A request is leaving the egress now, `queued` until its barrier admission (call immediately before the send). */
  dispatch(origin: string, method: string, universe: EgressUniverse): OriginDispatch {
    const { close, ...request } = this.openDispatch(origin, method, universe, A_REQUEST)
    return { ...request, settle: () => close('unknown') }
  }

  /** A sign-in of the host may write to `origin` from its admission until it settles; no fact ever records it. */
  signIn(
    origin: string,
    universe: EgressUniverse,
    owner: SignInOwner,
  ): { admitted(): void; settle(end: SignInEnd): void } {
    const { admitted, close } = this.openDispatch(origin, SIGN_IN_METHOD, universe, {
      kind: 'sign_in',
      owner,
    })
    return { admitted, settle: close }
  }

  /**
   * Until the returned (idempotent) call, every request of this ledger also stands on `retest`'s list, those in flight now
   * included. One already listed there stays until it ends. Sign-ins are left out: `retest` has marks of its own for them.
   */
  mirrorRequestsTo(retest: OriginDispatchLedger): () => void {
    this.listeners.add(retest)
    for (const entry of this.open) if (entry.sentBy.kind === 'request') retest.mirror(entry)
    return () => void this.listeners.delete(retest)
  }

  /** List `entry` of another ledger here, on this ledger's own marks, from now until it ends there. */
  private mirror(entry: OpenEntry): void {
    const { admitted, close } = this.openListed(
      entry.origin,
      entry.method,
      entry.universe,
      A_REQUEST,
    )
    if (entry.admittedAfterSeq !== null) admitted()
    entry.mirrors.push({
      admitted,
      settle: end => (end === 'reached' ? close('answered', true) : close(end)),
    })
  }

  private openDispatch(
    origin: string,
    method: string,
    universe: EgressUniverse,
    sentBy: DispatchSender,
  ): Omit<OriginDispatch, 'settle'> & { close(end: SignInEnd): void } {
    return this.openListed(origin, method, exchangeUniverseIdOf(universe), sentBy)
  }

  private openListed(
    origin: string,
    method: string,
    universe: string,
    sentBy: DispatchSender,
  ): Omit<OriginDispatch, 'settle'> & { close(end: SignInEnd, reached?: true): void } {
    const entry: OpenEntry = {
      universe,
      origin,
      method: method.toUpperCase(),
      sentBy,
      sentAfterSeq: this.highWater,
      admittedAfterSeq: null,
      sentAtStep: ++this.step,
      order: null,
      mirrors: [],
    }
    this.open.add(entry)
    // Every admission happens on an open entry, so an overlap at any admit was first observed at a dispatch open.
    if (this.open.size > 1) this.observedMode = 'concurrent_live'
    if (sentBy.kind === 'request') for (const retest of this.listeners) retest.mirror(entry)
    return {
      admitted: () => {
        if (!this.open.has(entry) || entry.admittedAfterSeq !== null) return
        entry.admittedAfterSeq = this.highWater
        entry.sentAtStep = ++this.step
        for (const m of entry.mirrors) m.admitted()
      },
      landed: () =>
        (entry.order ??= Object.freeze({
          runSentOrder: entry.sentAtStep,
          runDoneOrder: ++this.step,
        })),
      recorded: fact => {
        if (!this.open.delete(entry)) return 'not_open'
        const afterSeq = entry.admittedAfterSeq ?? entry.sentAfterSeq
        const { universe: reached, sentAtStep: atStep } = entry
        this.dispatched.set(fact.exchangeId, { afterSeq, atStep, universe: reached })
        this.observe(fact)
        for (const m of entry.mirrors) m.settle('reached')
        return entry.admittedAfterSeq === null ? 'recorded_unadmitted' : 'recorded'
      },
      close: (end, reached) => {
        if (!this.open.delete(entry)) return
        for (const m of entry.mirrors) m.settle('unknown')
        // A `queued` dispatch refused / timed out / aborted at the barrier never reached the target: no trace.
        const sentAfterSeq = entry.admittedAfterSeq ?? (reached ? entry.sentAfterSeq : null)
        if (sentAfterSeq === null) return
        const { origin: o, method: m } = entry
        this.abandoned[sentBy.kind].retain({
          universe: entry.universe,
          origin: o,
          method: m,
          sentBy,
          dispatchedAfterSeq: sentAfterSeq,
          settledAfterSeq: this.highWater,
          endedAtStep: end === 'answered' ? ++this.step : null,
        })
      },
    }
  }

  /**
   * The app never finished the exchange that `fact` records (a WebSocket that broke without a close frame): the fact stands
   * for what was seen of it, and the app may still write for it at any time after.
   */
  leftUnfinished(fact: RecordedStamp): void {
    this.unfinished.set(fact.exchangeId, fact.seq)
  }

  /** Whether an exchange of `universes` that the app never finished ({@link leftUnfinished}) may write during `window`. */
  unfinishedInWindow(window: DispatchWindow, universes: DispatchUniverses): boolean {
    return [...this.unfinished].some(
      ([exchangeId, seq]) =>
        this.mayReach({ exchangeId }, universes) &&
        overlapsWindow(
          {
            dispatchedAfterSeq: this.dispatchedAfterSeq({ exchangeId, seq }),
            settledAfterSeq: seq,
          },
          window,
        ),
    )
  }

  /** A fact recorded into the run log without a dispatch of its own (it still advances the seq high-water). */
  observe(fact: RecordedStamp): void {
    this.highWater = Math.max(this.highWater, fact.seq)
  }

  /** The fact's send mark ({@link DispatchStamp}); a fact no dispatch covered is placed only under `serial_retest`. */
  dispatchStampOf(fact: RecordedStamp): DispatchStamp {
    const sent = this.dispatched.get(fact.exchangeId)
    if (sent !== undefined) return { kind: 'dispatched', afterSeq: sent.afterSeq }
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

  /** The universes `exchanges` reached; `any` when there is none, or one of them no dispatch covered. */
  universesOf(exchanges: readonly Pick<RecordedStamp, 'exchangeId'>[]): DispatchUniverses {
    const ids = new Set<string>()
    for (const { exchangeId } of exchanges) {
      const sent = this.dispatched.get(exchangeId)
      if (sent === undefined) return ANY_UNIVERSE
      ids.add(sent.universe)
    }
    return ids.size === 0 ? ANY_UNIVERSE : { kind: 'only', ids }
  }

  /** Whether the fact may have touched the state of `universes` (one no dispatch covered always may). */
  mayReach(fact: Pick<RecordedStamp, 'exchangeId'>, universes: DispatchUniverses): boolean {
    const sent = this.dispatched.get(fact.exchangeId)
    return sent === undefined || includesUniverse(universes, sent.universe)
  }

  /** Every admitted dispatch without a recorded fact: on the wire now, or abandoned on a transport failure. */
  unrecorded(): readonly UnrecordedDispatch[] {
    const inFlight: UnrecordedDispatch[] = []
    for (const e of this.open) {
      if (e.admittedAfterSeq === null) continue // parked before the barrier: zero bytes on the wire
      inFlight.push({
        universe: e.universe,
        origin: e.origin,
        method: e.method,
        sentBy: e.sentBy,
        dispatchedAfterSeq: e.admittedAfterSeq,
        settledAfterSeq: null,
        endedAtStep: null,
      })
    }
    return [...this.abandoned.request.kept, ...this.abandoned.sign_in.kept, ...inFlight]
  }

  /**
   * Did somebody change the app during `window`? Every unrecorded dispatch of `universes` that overlaps it, sign-ins
   * included (every other span is outside it), plus whether an evicted abandoned span may overlap it.
   */
  unrecordedInWindow(window: DispatchWindow, universes: DispatchUniverses): UnrecordedWindowSpans {
    const requests = this.unansweredRequestsInWindow(window, universes)
    return {
      spans: [...requests.spans, ...this.spansInWindow('sign_in', window, universes)],
      abandonedOverflowed:
        requests.abandonedOverflowed || this.abandoned.sign_in.overflowedInto(window, universes),
    }
  }

  /** May the script have written content during `window`? As {@link unrecordedInWindow}, without the sign-ins of the host. */
  unansweredRequestsInWindow(
    window: DispatchWindow,
    universes: DispatchUniverses,
  ): UnrecordedWindowSpans {
    return {
      spans: this.spansInWindow('request', window, universes),
      abandonedOverflowed: this.abandoned.request.overflowedInto(window, universes),
    }
  }

  /**
   * Where `d` wrote, seen from the two reads of `window`: `before` the first was sent, `after` the last landed, or perhaps
   * `during`. A first read that no dispatch covered has no known send, so nothing is known to have ended before it.
   */
  placeOf(d: UnrecordedDispatch, { first, last }: ReadWindow): 'before' | 'during' | 'after' {
    if (d.dispatchedAfterSeq >= last.seq) return 'after'
    const sent = this.dispatched.get(first.exchangeId)
    const endedBefore = sent !== undefined && d.endedAtStep !== null && d.endedAtStep < sent.atStep
    return endedBefore ? 'before' : 'during'
  }

  private spansInWindow(
    kind: DispatchSender['kind'],
    window: DispatchWindow,
    universes: DispatchUniverses,
  ): readonly UnrecordedDispatch[] {
    return this.unrecorded().filter(
      d =>
        d.sentBy.kind === kind &&
        includesUniverse(universes, d.universe) &&
        overlapsWindow(d, window),
    )
  }
}

const ledgers = new WeakMap<object, OriginDispatchLedger>()

/** The dispatch-order ledger of one run fact log (created on first use, collected with the log). */
export function originDispatchLedgerOf(factLog: object): OriginDispatchLedger {
  let ledger = ledgers.get(factLog)
  if (!ledger) ledgers.set(factLog, (ledger = new OriginDispatchLedger()))
  return ledger
}
