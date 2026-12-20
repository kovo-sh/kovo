/**
 * Cloned sub-round transcript execution (`layer: verify`, C105 W0): the ONE isolated-round primitive every host
 * auto-armer settles through.
 *
 * A sub-round is a fresh transcript seeded with exactly the exchanges the armer names (its own arm ledger: no script
 * canaries, adopt bindings, probe tags or browser navigation slots), sharing the parent round's host seq counter so
 * host order stays total.
 * Every hop the sub-round sends joins the parent transcript afterwards (success, rejection or throw alike), so the
 * parent's later settlements and diagnostics see every wire fact the host produced; nothing is dropped.
 */
import { newProveRoundBindings } from '../prove-explicit-bindings.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import type { RoundState } from '../prove-round-state.ts'

/** An isolated round over `seed`: fresh transcript, canaries and bindings; the parent's seq counter is shared. */
function cloneSubRound(state: RoundState, seed: readonly RecordedProveExchange[]): RoundState {
  const sub: RoundState = {
    ...state,
    exchanges: [...seed],
    canaries: [],
    bindings: newProveRoundBindings(state.bindings.cliArgs),
    // Its own navigation slots: a parent's manual `probe` / `control` never shadows a navigation the armer judges.
    browserAttestations: [],
  }
  Object.defineProperty(sub, 'seq', {
    get: () => state.seq,
    set: (v: number) => {
      state.seq = v
    },
    enumerable: true,
  })
  return sub
}

/** Appends the sub-round's newly sent hops to the parent transcript (host order; seeded exchanges never duplicate). */
function joinSubRoundHops(state: RoundState, sub: RoundState): void {
  const recorded = new Set(state.exchanges.map(e => e.exchangeId))
  state.exchanges.push(...sub.exchanges.filter(e => !recorded.has(e.exchangeId)))
}

/** Runs `body` on an isolated sub-round seeded with `seed`; its hops join the parent transcript however it ends. */
export async function withSubRound<T>(
  state: RoundState,
  seed: readonly RecordedProveExchange[],
  body: (sub: RoundState) => Promise<T>,
): Promise<T> {
  const sub = cloneSubRound(state, seed)
  try {
    return await body(sub)
  } finally {
    joinSubRoundHops(state, sub)
  }
}
