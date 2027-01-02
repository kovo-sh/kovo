/**
 * Hand-built chains for the settlement suites: a test that pins what the kernel says of a chain the host itself would
 * never derive (a self-granted value, a write, a privileged producer) sends its hops here and settles them directly. Each
 * consumer's ablation control goes first, over the production dispatch and its ablation stamp.
 */
import { mintExchangeId } from '../../src/server/core/ids/custody-ids.ts'
import {
  CHAIN_ABLATION_ROLE,
  synthesizeChainDecoy,
} from '../../src/server/verify/coding-prove/prove-chain-ablation.ts'
import type {
  ChainEdge,
  ChainHandoff,
  WireChain,
} from '../../src/server/verify/coding-prove/prove-chain-types.ts'
import type { ProveHostCore } from '../../src/server/verify/coding-prove/prove-host-core.ts'
import {
  dispatchExchange,
  dispatchPreparedExchange,
  prepareExchange,
} from '../../src/server/verify/coding-prove/prove-host-dispatch.ts'
import type { RecordedProveExchange } from '../../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../../src/server/verify/coding-prove/prove-round-state.ts'
import type { ProveHttpRequest } from '../../src/server/verify/coding-prove/prove-sandbox-api.ts'

interface Round {
  readonly core: ProveHostCore
  readonly state: RoundState
}

/** The string `key` of `producer`'s JSON answer, as a handoff. */
export function handed(producer: RecordedProveExchange, key = 'token'): ChainHandoff {
  const value = (producer.responseJson as Record<string, string>)[key]
  if (typeof value !== 'string') throw new Error(`${producer.exchangeId} answered no ${key}`)
  return { producer, value, source: { kind: 'http_response', from: 'body' } }
}

/** Send `persona`'s request with a decoy for every handed value, then the request itself. */
export async function consume(
  { core, state }: Round,
  persona: string,
  handoffs: readonly ChainHandoff[],
  requestOf: (...values: string[]) => ProveHttpRequest,
): Promise<{
  readonly decoy: RecordedProveExchange
  readonly consumer: RecordedProveExchange
  readonly edges: ChainEdge[]
}> {
  const decoys = handoffs.map(h => synthesizeChainDecoy(h.value)!)
  const request = { ...requestOf(...decoys), role: CHAIN_ABLATION_ROLE }
  const prepared = await prepareExchange(core, state, persona, request, false)
  const decoy = await dispatchPreparedExchange(core, state, {
    ...{ ...prepared, wireArm: 'chain_ablation_decoy', usedHandles: new Set<string>() },
  })
  const real = requestOf(...handoffs.map(h => h.value))
  const consumer = await dispatchExchange(core, state, persona, real)
  const ablation = mintExchangeId(decoy.exchangeId)
  return { decoy, consumer, edges: handoffs.map(h => ({ ...h, consumer, ablation })) }
}

export const chainOf = (
  hops: readonly RecordedProveExchange[],
  edges: readonly ChainEdge[],
): WireChain => {
  const [first, ...rest] = hops
  if (first === undefined) throw new Error('a chain has a hop')
  return { hops: [first, ...rest], edges }
}
