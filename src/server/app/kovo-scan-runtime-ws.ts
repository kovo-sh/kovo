/**
 * Runtime WebSocket binding for `createKovoScanRuntime`: serves `CodingProveHost.sendWebsocket` (`kovo.ws`
 * in proof scripts) through the one authoritative WebSocket path, `RequestBroker.probeWebsocket` — the
 * full broker WS pipeline (subprotocol validation, destructive-content check on sent frames, admission
 * engine + audit, DNS pin, rate-limit lease, redaction projection). The runtime only adds what it owns:
 * scope (allowed origins), the run's origin-budget breaker (wire permit before the dial, latency /
 * timeout accounting after it so WS dials count toward tarpit quarantine), persona credential headers
 * (wire headers + cookie jar), which the broker treats as approved persona credentials and redacts from
 * every returned frame / error, and truncation telemetry for the registered conversation envelope.
 */
import { BrokerDenied, RequestBroker, type Grant } from '../boundary/transport/broker.ts'
import type {
  BrokerWebsocketRequest,
  BrokerWebsocketResult,
} from '../boundary/transport/broker-ws.ts'
import type { TarpitTransition } from '../boundary/transport/origin-budget-breaker.ts'
import { RUNTIME_PROVE_WS_BUDGETS } from '../core/budgets/run-safety-budgets-transport.ts'
import type { NamedSecret } from '../core/redact/redact-types.ts'
import type { CodingProveWsSend } from '../verify/coding-prove/index.ts'

export interface RuntimeWebsocketDeps {
  readonly allowedOriginSet: ReadonlySet<string>
  /** Origin-budget breaker permit; a refusal throws before any dial. */
  readonly acquirePermit: (origin: string) => { ok: true } | { ok: false; reason: string }
  /** Breaker accounting after the dial (same tarpit quarantine as the runtime's HTTP hops). */
  readonly recordLatency: (origin: string, elapsedMs: number) => TarpitTransition
  readonly recordTimeout: (origin: string) => TarpitTransition
  /** Classifies a thrown wire error as a timeout (the runtime's `isWireTimeout`). */
  readonly isWireTimeout: (err: unknown) => boolean
  /** Persona credential headers (wire headers + cookie jar) for the upgrade request. */
  readonly personaHeaders: (persona: string, origin: string) => Record<string, string>
  /** Persona credential values the broker's redaction projection scrubs from frames / errors. */
  readonly credentialNeedles: readonly string[]
  readonly isDisposed: () => boolean
  readonly bump: (name: string, delta?: number) => void
  readonly now: () => number
}

function originPorts(origins: ReadonlySet<string>): number[] {
  return [...origins].map(o => new URL(o)).flatMap(u => (u.port ? [Number(u.port)] : []))
}

/** Never-silent envelope accounting: frame / byte budget hits on the raw and GraphQL-over-WS paths. */
function countTruncation(result: BrokerWebsocketResult, bump: (name: string) => void): void {
  const B = RUNTIME_PROVE_WS_BUDGETS
  const gqlOutcome = result.graphqlWs?.outcome
  if (result.receivedFrames >= B.maxFrames || gqlOutcome === 'frame_budget_exhausted') {
    bump('broker.ws_frame_budget_reached')
  }
  if (result.totalBytes >= B.maxBytes || gqlOutcome === 'byte_budget_exhausted') {
    bump('broker.ws_byte_budget_reached')
  }
}

export function createRuntimeWebsocketSend(deps: RuntimeWebsocketDeps): CodingProveWsSend {
  const B = RUNTIME_PROVE_WS_BUDGETS
  const broker = new RequestBroker({ rejectUnauthorized: true })
  const secrets: NamedSecret[] = deps.credentialNeedles.map(value => ({
    value,
    placeholder: '[redacted]',
  }))
  const grant: Grant = {
    tier: 2,
    // Env-gated (KOVO_ALLOW_LOCAL_LAB): private in-scope origins are reachable only in local-lab runs.
    allowLocalLab: true,
    allowedPorts: originPorts(deps.allowedOriginSet),
    secrets,
    canRead: origin => deps.allowedOriginSet.has(origin),
    audit: outcome => {
      if (outcome === 'denied') deps.bump('broker.ws_denied')
    },
  }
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
    const personaKey = persona ?? 'anonymous'
    const personaHeaders = deps.personaHeaders(personaKey, req.origin)
    const authed = Object.keys(personaHeaders).length > 0
    // Persona identity is host-owned: the broker resolves it only from the runtime's credential headers.
    const { persona: _p, personaHandle: _h, personaHeaders: _ph, ...unbound } = req
    const requested = req.timeoutMs ?? B.defaultTimeoutMs
    const timeoutMs = Math.max(1, Math.min(requested, B.maxTimeoutMs))
    const brokerReq: BrokerWebsocketRequest = {
      ...unbound,
      maxFrames: B.maxFrames,
      maxBytes: B.maxBytes,
      timeoutMs,
      ...(authed ? { persona: personaKey, personaHeaders } : {}),
    }
    const started = deps.now()
    const quarantined = (tr: TarpitTransition): void => {
      if (tr.newlyQuarantined) deps.bump('broker.origin_quarantined')
    }
    let result: BrokerWebsocketResult
    try {
      const signal = AbortSignal.timeout(timeoutMs + B.admissionGraceMs)
      result = await broker.probeWebsocket(brokerReq, grant, signal)
    } catch (err) {
      // An admission denial never dialed the origin; only wire outcomes feed tarpit accounting.
      if (err instanceof BrokerDenied) throw err
      quarantined(
        deps.isWireTimeout(err)
          ? deps.recordTimeout(req.origin)
          : deps.recordLatency(req.origin, Math.max(0, deps.now() - started)),
      )
      throw err
    }
    const elapsed = Math.max(0, deps.now() - started)
    const timedOut = result.graphqlWs?.outcome === 'timeout' || elapsed >= timeoutMs
    quarantined(timedOut ? deps.recordTimeout(req.origin) : deps.recordLatency(req.origin, elapsed))
    deps.bump('broker.ws_exchanges')
    countTruncation(result, deps.bump)
    return { ...result, personaHandle: persona }
  }
}
