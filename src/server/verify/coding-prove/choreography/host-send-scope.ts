/**
 * An isolated scope for host sends (`layer: verify`): the one primitive a host auto-armer settles an extra arm through.
 *
 * The scope is a sub-round (`subRoundOf`) over exactly the exchanges the armer names, with its own arm ledger: no script
 * canaries, adopt bindings, probe tags or browser navigation slots. It shares the parent round's seq counter and causal
 * clock, so host order stays total and a joined hop keeps its stamps on the parent. Every hop the scope sends joins the
 * parent transcript afterwards (success, rejection or throw alike), so the parent's later settlements and diagnostics
 * see every wire fact the host produced; nothing is dropped.
 */
import type { ArmerCounterSink } from '../auto-armer/types.ts'
import { newProveRoundBindings } from '../prove-explicit-bindings.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import { type RoundState, subRoundOf } from '../prove-round-state.ts'

/** Appends the scope's newly sent hops to the parent transcript (host order; seeded exchanges never duplicate). */
function joinParent(parent: RoundState, scope: RoundState): void {
  const recorded = new Set(parent.exchanges.map(e => e.exchangeId))
  for (const e of scope.exchanges)
    if (!recorded.has(e.exchangeId)) parent.choreography.transcript.append(parent, e)
}

/** Runs `body` in a host send scope seeded with `seed`; its hops join the parent transcript however it ends. */
export async function withHostSendScope<T>(
  parent: RoundState,
  seed: readonly RecordedProveExchange[],
  onCounter: ArmerCounterSink,
  body: (scope: RoundState) => Promise<T>,
): Promise<T> {
  const own = {
    exchanges: [...seed],
    canaries: [],
    bindings: newProveRoundBindings(parent.bindings.cliArgs),
    // Its own navigation slots: a parent's manual `probe` / `control` never shadows a navigation the armer judges.
    browserAttestations: [],
  }
  const scope = subRoundOf(parent, own, onCounter)
  try {
    return await body(scope)
  } finally {
    joinParent(parent, scope)
  }
}
