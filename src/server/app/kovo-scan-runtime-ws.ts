/**
 * Runtime WebSocket binding for `createKovoScanRuntime`: serves `CodingProveHost.sendWebsocket` (`kovo.ws`
 * in proof scripts). It rides the same wire primitives as `RequestBroker.probeWebsocket`
 * (`defaultWsTransport` for raw frame probes, `runGraphqlWsExchange` for GraphQL-over-WS plans), dialed on
 * the EgressGateway-validated, DNS-pinned address under the run's egress policy. Scope, origin-budget
 * permits and persona credential headers come from the runtime; persona credential values are scrubbed
 * from every returned frame and error before the proof script sees them.
 */
import { resolveAndValidateHost, type EgressPolicy } from '../boundary/egress/gateway.ts'
import { preferredPinnedAddress } from '../boundary/transport/broker-helpers.ts'
import {
  defaultWsTransport,
  type BrokerWebsocketRequest,
  type BrokerWebsocketResult,
} from '../boundary/transport/broker-ws.ts'
import type { WebsocketWireResult } from '../boundary/transport/spi.ts'
import { graphqlWsSubprotocol, runGraphqlWsExchange } from '../boundary/transport/ws-broker.ts'
import { RUNTIME_PROVE_WS_BUDGETS } from '../core/budgets/run-safety-budgets-transport.ts'
import type { CodingProveWsSend } from '../verify/coding-prove/index.ts'

export interface RuntimeWebsocketDeps {
  readonly allowedOriginSet: ReadonlySet<string>
  readonly egressPolicy: EgressPolicy
  /** Origin-budget breaker permit; a refusal throws before any dial. */
  readonly acquirePermit: (origin: string) => { ok: true } | { ok: false; reason: string }
  /** Persona credential headers (wire headers + cookie jar) for the upgrade request. */
  readonly personaHeaders: (persona: string, origin: string) => Record<string, string>
  /** Persona credential values scrubbed from returned frames / errors. */
  readonly credentialNeedles: readonly string[]
  readonly isDisposed: () => boolean
  readonly bump: (name: string, delta?: number) => void
  readonly now: () => number
}

function scrubNeedles(text: string, needles: readonly string[]): string {
  let out = text
  for (const needle of needles) out = out.split(needle).join('[redacted]')
  return out
}

export function createRuntimeWebsocketSend(deps: RuntimeWebsocketDeps): CodingProveWsSend {
  const B = RUNTIME_PROVE_WS_BUDGETS
  return async (persona, req: BrokerWebsocketRequest): Promise<BrokerWebsocketResult> => {
    if (deps.isDisposed()) throw new Error('KovoScanRuntime is disposed')
    if (!deps.allowedOriginSet.has(req.origin)) {
      deps.bump('broker.off_scope_refused')
      throw new Error(`broker refused off-scope websocket origin ${req.origin}`)
    }
    const permit = deps.acquirePermit(req.origin)
    if (!permit.ok) {
      deps.bump(`broker.${permit.reason}`)
      throw new Error(`broker denied ${req.origin}: ${permit.reason}`)
    }
    const validated = await resolveAndValidateHost(
      new URL(req.pathAndQuery, req.origin),
      deps.egressPolicy,
      'GET',
    )
    const address = preferredPinnedAddress(validated.addresses)
    const personaKey = persona ?? 'anonymous'
    const headers: Record<string, string> = {
      ...deps.personaHeaders(personaKey, req.origin),
      origin: req.originHeader ?? req.origin,
    }
    const requested = req.timeoutMs ?? B.defaultTimeoutMs
    const timeoutMs = Math.max(1, Math.min(requested, B.maxTimeoutMs))
    const gql = req.graphqlSubscription ?? null
    const options = {
      headers,
      subprotocols: gql ? [graphqlWsSubprotocol(gql.dialect)] : req.subprotocols,
      sendMessages: gql ? [] : [...(req.sendMessages ?? [])],
      maxFrames: B.maxFrames,
      maxBytes: B.maxBytes,
      timeoutMs,
      rejectUnauthorized: true,
    }
    const started = deps.now()
    const deadline = AbortSignal.timeout(timeoutMs)
    const raw: WebsocketWireResult = gql
      ? await runGraphqlWsExchange(validated.url, address, options, gql, deadline)
      : await defaultWsTransport(validated.url, address, deadline, options)
    deps.bump('broker.ws_exchanges')
    if (raw.frames.length >= B.maxFrames * 2) deps.bump('broker.ws_frame_budget_reached')
    const scrub = (t: string): string => scrubNeedles(t, deps.credentialNeedles)
    const frames = raw.frames.map(f => ({ ...f, data: scrub(f.data) }))
    return {
      origin: req.origin,
      pathAndQuery: req.pathAndQuery,
      personaHandle: persona,
      originHeader: headers.origin ?? null,
      connected: raw.connected,
      upgradeStatus: raw.upgradeStatus,
      upgradeHeaders: raw.upgradeHeaders,
      subprotocol: raw.subprotocol,
      sentFrames: frames.filter(f => f.direction === 'sent').length,
      receivedFrames: frames.filter(f => f.direction === 'received').length,
      totalBytes: frames.reduce((n, f) => n + f.bytes, 0),
      frames,
      closeCode: raw.closeCode,
      closeReason: raw.closeReason === null ? null : scrub(raw.closeReason),
      error: raw.error === null ? null : scrub(raw.error),
      durationMs: deps.now() - started,
      graphqlWs: raw.graphqlWs ?? null,
    }
  }
}
