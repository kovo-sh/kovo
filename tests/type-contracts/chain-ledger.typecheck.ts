/**
 * Council c82 W0-Y compile-time contract suite for the proof-chain ADTs (type-only; never executed, never a
 * `node --test` file). Each `@ts-expect-error` pins a hole the ADTs close; if one reopens, the directive goes unused
 * and `tsc` fails with TS2578. Every negative sits beside a positive control so the suite cannot pass vacuously.
 */
import type { ExchangeId } from '../../src/shared/brands.ts'
import type {
  AblationOutcome,
  BuildableChainEdge,
  ChainEdge,
  ChainEdgeIntent,
  ChainSettlementOutcome,
  ChainValueHandle,
  NotSentAblation,
  ObservedChainEdge,
  SentAblation,
} from '../../src/server/verify/coding-prove/prove-chain-types.ts'
import type { RoundChainState } from '../../src/server/verify/coding-prove/prove-round-state.ts'

declare const rawString: string
declare const handle: ChainValueHandle
declare const exchange: ExchangeId

// --- ChainValueHandle: a raw string is never a host mint handle ---
declare function requiresHandle(value: ChainValueHandle): void
requiresHandle(handle)
// @ts-expect-error a raw `string` is not a ChainValueHandle
requiresHandle(rawString)
// @ts-expect-error a handle-shaped string literal is still not a ChainValueHandle
requiresHandle('__KOVO_MINT_0123456789abcdef__')
const handleAsString: string = handle

// --- RoundChainState / ChainEdgeIntent: a declared chain requires its edge list; an edge carries a handle, never raw text ---
const undeclared: RoundChainState = { kind: 'undeclared' }
const declared: RoundChainState = { kind: 'declared', hops: [], values: [], edges: [] }
// @ts-expect-error a declared chain must carry its edges
const declaredWithoutEdges: RoundChainState = { kind: 'declared', hops: [], values: [] }
const intent: ChainEdgeIntent = { producer: exchange, consumerStep: 1, value: handle }
// @ts-expect-error an edge intent cannot carry a raw string value
const rawValueIntent: ChainEdgeIntent = { producer: exchange, consumerStep: 1, value: rawString }

// --- AblationOutcome: a not_sent ablation has no exchange to cite ---
const sentAblation: AblationOutcome = { kind: 'sent', exchange, ablatedWith: handle }
const unsentAblation: AblationOutcome = { kind: 'not_sent', reason: 'egress_refused' }
// @ts-expect-error a not_sent ablation cannot cite an exchange
const unsentWithExchange: AblationOutcome = { kind: 'not_sent', reason: 'egress_refused', exchange }
// @ts-expect-error a sent ablation must cite its exchange
const sentWithoutExchange: AblationOutcome = { kind: 'sent', ablatedWith: handle }

// --- BuildableChainEdge: only the sent ablation arm satisfies it ---
declare const sentEdge: ChainEdge<SentAblation>
declare const unsentEdge: ChainEdge<NotSentAblation>
declare const observedEdge: ObservedChainEdge
const buildable: BuildableChainEdge = sentEdge
// @ts-expect-error an edge whose ablation was not_sent cannot be a buildable edge
const unsentBuildable: BuildableChainEdge = unsentEdge
// @ts-expect-error an edge whose ablation arm is not narrowed to sent cannot be a buildable edge
const observedBuildable: BuildableChainEdge = observedEdge
if (observedEdge.ablation.kind === 'sent') {
  const narrowed: ChainEdge<SentAblation> = { ...observedEdge, ablation: observedEdge.ablation }
  const narrowedBuildable: BuildableChainEdge = narrowed
}

// --- ChainSettlementOutcome: a buildable settlement admits only sent edges ---
const settled: ChainSettlementOutcome = { kind: 'buildable', edges: [sentEdge] }
const refusedUnsent: ChainSettlementOutcome = {
  kind: 'refused',
  code: 'chain_ablation_unsent',
  edge: unsentEdge,
}
const refusedUndeclared: ChainSettlementOutcome = {
  kind: 'refused',
  // @ts-expect-error an undeclared chain is refused at the sandbox call, never as a settlement outcome
  code: 'chain_ledger_undeclared',
  edge: unsentEdge,
}
const settledWithUnsent: ChainSettlementOutcome = {
  kind: 'buildable',
  // @ts-expect-error a buildable settlement cannot include a not_sent edge
  edges: [sentEdge, unsentEdge],
}
const refusedWithSent: ChainSettlementOutcome = {
  kind: 'refused',
  code: 'chain_ablation_unsent',
  // @ts-expect-error a chain_ablation_unsent refusal must name a not_sent edge
  edge: sentEdge,
}

// --- Exhaustiveness: every AblationOutcome arm is handled, so the default arm is `never` ---
function ablationExchange(outcome: AblationOutcome): ExchangeId | 'unsent' {
  switch (outcome.kind) {
    case 'sent':
      return outcome.exchange
    case 'not_sent':
      return 'unsent'
    default: {
      const exhausted: never = outcome
      return exhausted
    }
  }
}
