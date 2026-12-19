/**
 * WebSocket `Transport` adapter for the Section 3.2 pipeline (W2-A).
 *
 * Raw frame probes go through the broker's injected `WebsocketTransport` (`BrokerOptions.wsTransport`
 * or the default one-shot client); a staged GraphQL-over-WS plan (`graphqlSubscription`) runs
 * `runGraphqlWsExchange`. Both ride the one live `BrokerWsSession` (origin quiesce gate per client frame, live
 * Plane-1 timeline) on the DNS-pinned address through the configured egress. Frames are returned pre-redaction; the `redaction-projection` stage redacts them.
 * No `EgressGateway` use.
 */
import type { WebsocketTransport } from '../broker.ts'
import type { ExchangeCtx, Transport } from '../spi.ts'
import { openWire } from '../wire-helpers.ts'
import { runGraphqlWsExchange } from '../ws-broker.ts'

export interface WsTransportDeps {
  /** Resolves the one-shot WebSocket wire transport per exchange. */
  readonly wire: () => WebsocketTransport
}

export function createWsTransport(deps: WsTransportDeps): Transport {
  return Object.freeze<Transport>({
    protocol: 'ws',
    async send(ctx: ExchangeCtx): Promise<void> {
      const wire = ctx.hop.wire
      if (wire?.protocol !== 'ws') throw new Error('ws transport: no ws wire request staged')
      openWire(ctx, wire)
      const raw = wire.graphqlWs
        ? await runGraphqlWsExchange(wire.url, wire.address, wire.options, wire.graphqlWs, wire.deadline)
        : await deps.wire()(wire.url, wire.address, wire.deadline, wire.options)
      ctx.response = { protocol: 'ws', raw }
    },
  })
}
