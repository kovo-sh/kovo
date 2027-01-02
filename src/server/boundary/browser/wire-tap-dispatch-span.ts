/**
 * EP-W0 M4a: the pre-send dispatch span of one rendered-visit hop on its run's host dispatch-order ledger. The fact
 * log stamps `seq` when a response LANDS, so a page write sent inside another worker's proof window but answered after
 * its readback is invisible to completion order; the wire tap therefore opens the hop's span BEFORE the broker send
 * (`queued`), the broker's origin quiesce barrier admits it (`onQuiesceAdmitted`: bytes may now reach the wire), the
 * run's visit recorder closes it when the hop's host fact lands, and the wire tap settles it in a `finally` (a hop
 * refused before admission leaves no trace; one admitted and never recorded stays an abandoned overlap span).
 *
 * The run host binds the run's opener here (this boundary layer never sees the `verify` ledger), keyed by the run
 * grant's scope policy object: every scoped-browser grant spreads the run grant, so its hops carry that same object,
 * and the binding is collected with the run's grant (no run-id registry, no disposer). Passive asset hydration opens
 * nothing: it is never a host fact. A hop with no bound opener (no run fact log) opens nothing either, as an unlogged
 * egress hop does; its fact then reads `unstamped` on a concurrent run (fail closed), never a fabricated mark.
 *
 * A change that a page makes at the lab's Firestore leaves without the broker and ends without a fact (`lab-data-turns.ts`): its span is
 * admitted when its turn begins, and settled when its answer is here, so the ledger keeps it as one that may have changed something.
 * The budget of the run counts a request when its record is written. This one has none, so it is counted when it leaves.
 */
import type { EgressUniverse } from '../../core/ids/exchange-universe.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { BrokerExchangeResult, Grant } from '../transport/broker.ts'
import type { BrowserHopQuiesce } from './wire-tap.ts'

/** One hop's span as the wire tap drives it (the run host's opener also closes it on the recorded fact). */
export interface BrowserDispatchSpan {
  /** The broker's origin quiesce barrier admitted the hop; idempotent. */
  readonly admitted: () => void
  /** Idempotent; always called once the hop is done (an admitted, never-recorded hop is kept as abandoned). */
  readonly settle: () => void
}

/** Opens one hop's span on the run ledger immediately before the broker send. */
export type BrowserDispatchOpener = (
  origin: string,
  method: string,
  universe: EgressUniverse,
) => BrowserDispatchSpan

interface RunDispatches {
  readonly open: BrowserDispatchOpener
  readonly chargeUnrecorded: () => void
}

const dispatchesByRunScope = new WeakMap<ScopePolicy, RunDispatches>()

/**
 * The run host's binding of its ledger opener to the run grant's scope policy (a rebind replaces it). `chargeUnrecorded` counts one
 * request, of which no record will be written, toward the budget of the run.
 */
export function bindBrowserDispatchOpener(
  runScope: ScopePolicy,
  open: BrowserDispatchOpener,
  chargeUnrecorded: () => void,
): void {
  dispatchesByRunScope.set(runScope, { open, chargeUnrecorded })
}

/** What the wire tap attests of one recorded hop: the universe it dialed and its span (`null`: it opened none). */
export interface VisitDispatch {
  readonly universe: EgressUniverse
  readonly span: BrowserDispatchSpan | null
}

const dispatchOfExchange = new WeakMap<BrokerExchangeResult, VisitDispatch>()

/** One wire-tap hop's span handle; a hop with no span (asset hydration, unbound run) admits and settles nothing. */
export interface BrowserHopDispatch {
  /** The broker request's `onQuiesceAdmitted` hook. */
  readonly onQuiesceAdmitted: () => void
  /** Counts the hop toward the run's budget: for one that leaves and will have no record. */
  readonly chargeUnrecorded: () => void
  /** Hand the hop's universe and span to the run's visit recorder with its exchange ({@link takeVisitDispatch}). */
  bind(exchange: BrokerExchangeResult): void
  /** Called in the hop's `finally`. */
  settle(): void
}

/** Open the hop's span (call immediately before the broker send) through its grant's run opener. */
export function openBrowserHopDispatch(hop: {
  readonly grant: Pick<Grant, 'scopePolicy'>
  readonly url: URL
  readonly method: string
  readonly assetHydration: boolean
  readonly universe: EgressUniverse
}): BrowserHopDispatch {
  const scope = hop.grant.scopePolicy
  const run = hop.assetHydration || !scope ? undefined : dispatchesByRunScope.get(scope)
  const { universe } = hop
  const span = run ? run.open(hop.url.origin, hop.method, universe) : null
  return {
    onQuiesceAdmitted: () => span?.admitted(),
    chargeUnrecorded: () => run?.chargeUnrecorded(),
    bind: exchange => {
      dispatchOfExchange.set(exchange, { universe, span })
    },
    settle: () => span?.settle(),
  }
}

/** Take (and release) what the wire tap attested of `exchange`; `null` when no wire-tap hop bound it. */
export function takeVisitDispatch(exchange: BrokerExchangeResult): VisitDispatch | null {
  const dispatch = dispatchOfExchange.get(exchange) ?? null
  dispatchOfExchange.delete(exchange)
  return dispatch
}

/** Broker request fields of an admission: a round lease rides its worker (the barrier refuses any other) and token. */
export function brokerLeaseOf(quiesce: BrowserHopQuiesce): {
  readonly assignmentId?: string
  readonly leaseToken?: string
} {
  switch (quiesce.kind) {
    case 'hop_lease':
      return {}
    case 'round_lease':
      return { assignmentId: quiesce.hold.assignmentId, leaseToken: quiesce.hold.leaseToken }
    default:
      return assertNever(quiesce, 'BrowserHopQuiesce')
  }
}
