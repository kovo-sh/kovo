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
 */
import type { EgressUniverse } from '../../core/ids/exchange-universe.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import type { BrokerExchangeResult, Grant } from '../transport/broker.ts'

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

const openersByRunScope = new WeakMap<ScopePolicy, BrowserDispatchOpener>()

/** The run host's binding of its ledger opener to the run grant's scope policy (a rebind replaces it). */
export function bindBrowserDispatchOpener(
  runScope: ScopePolicy,
  opener: BrowserDispatchOpener,
): void {
  openersByRunScope.set(runScope, opener)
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
  const opener = hop.assetHydration || !scope ? undefined : openersByRunScope.get(scope)
  const { universe } = hop
  const span = opener ? opener(hop.url.origin, hop.method, universe) : null
  return {
    onQuiesceAdmitted: () => span?.admitted(),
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
