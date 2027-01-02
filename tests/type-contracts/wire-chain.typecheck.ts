/**
 * Compile-time contract suite for the proof-chain ADTs (type-only; never executed, never a `node --test` file). Each
 * `@ts-expect-error` pins a hole the ADTs close; if one reopens, the directive goes unused and `tsc` fails with TS2578.
 * Every negative sits beside a positive control so the suite cannot pass vacuously.
 */
import type { ExchangeId } from '../../src/shared/brands.ts'
import type {
  ChainEdge,
  ChainHandoff,
  ChainValueSource,
  WireChain,
} from '../../src/server/verify/coding-prove/prove-chain-types.ts'
import type { RecordedProveExchange } from '../../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

declare const hop: RecordedProveExchange
declare const exchange: ExchangeId
declare const rawId: string

// --- ChainEdge: a handoff is no edge until its ablation control was sent ---
const source: ChainValueSource = { kind: 'http_response', from: 'body' }
const handoff: ChainHandoff = { producer: hop, value: 'v', source }
const edge: ChainEdge = { ...handoff, consumer: hop, ablation: exchange }
// @ts-expect-error an edge must cite the exchange of its ablation control
const unsent: ChainEdge = { ...handoff, consumer: hop }
// @ts-expect-error an ablation control is a host-minted exchange id, never raw text
const typed: ChainEdge = { ...handoff, consumer: hop, ablation: rawId }

// --- WireChain: a chain has a hop, and holds ablated edges only ---
const chain: WireChain = { hops: [hop], edges: [edge] }
// @ts-expect-error a chain without a hop has no terminal
const empty: WireChain = { hops: [], edges: [] }
// @ts-expect-error a receipt is never built from a handoff whose control was not sent
const unablated: WireChain = { hops: [hop], edges: [handoff] }

// --- ChainValueSource: an HTTP read names no delivery ---
const mixed: ChainValueSource = {
  kind: 'http_response',
  from: 'body',
  // @ts-expect-error an answer's own value carries no delivery id
  deliveryId: 'plane:smtp:e:1',
}
