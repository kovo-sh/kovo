/**
 * The seam's brokered WebSocket request (split out of `live-egress.ts`): its port types and the one call that hands a
 * planned `kovo.ws` conversation to `RequestBroker.probeWebsocket` under the run's custody.
 */
import type {
  BrokerWebsocketRequest,
  BrokerWebsocketResult,
  BrokerWebsocketSend,
  Grant,
} from '../boundary/transport/broker.ts'
import type { HostNotAsked } from '../boundary/transport/origin-budget-breaker.ts'
import { circuitOfNotAsked } from '../boundary/transport/origin-outage-recovery.ts'
import type { WsOutboundMessage } from '../boundary/transport/broker-ws.ts'
import type { GraphqlWsSubscriptionPlan } from '../boundary/transport/ws-broker.ts'
import type { BrokerCircuitOutcome } from '../core/coverage/broker-circuit-outcome.ts'
import type { BrokerAssignmentId } from '../core/ids/broker-assignment.ts'
import { assertNever } from '../run-status.ts'
import { roundSessionBrokerHandle } from '../broker-session-isolation.ts'
import {
  stripSyntheticOperationFragment,
  SyntheticWireTargetError,
} from '../protocol/wire-target.ts'
import type { RuntimeForkDial, RuntimeRoundCaller } from '../core/ports/kovo-scan-runtime-http.ts'
import type { NamedSecret } from '../redact.ts'
import { wsHostHooksOf, type WsHostHooks } from '../verify/coding-prove/prove-ws-fact.ts'
import { isPersonaOwnedHeader, personaVaultHeaderNames } from './exchange-custody-helpers.ts'
import { assertV9BrokerAdmissible } from './live-seam-helpers.ts'

/** A held broker quiesce lease: the assignment that opened it + its explicit token (never ambient state). */
export interface V9QuiesceHold {
  readonly assignmentId: BrokerAssignmentId
  readonly leaseToken: string
}
export interface V9WebSocketRequest extends WsHostHooks {
  readonly runId: string
  /** The assignment the round's HTTP hops present: it keys the session jar the conversation shares with them. */
  readonly assignmentId: string
  /** The proof round's session key: the conversation is judged, and latched, with every other hop of that round. */
  readonly round: string
  readonly origin: string
  readonly path: string
  readonly query?: Readonly<Record<string, string>>
  readonly headers?: Readonly<Record<string, string>>
  readonly originHeader?: string
  readonly principalId?: string
  readonly subprotocols?: readonly string[]
  readonly sendMessages?: readonly WsOutboundMessage[]
  readonly graphqlSubscription?: GraphqlWsSubscriptionPlan
  readonly maxFrames?: number
  readonly maxBytes?: number
  readonly timeoutMs?: number
  /** The conversation's origin quiesce admission (a proof round's held lease, or a broker hop lease). */
  readonly quiesce: V9WsQuiesce
  /** The lab fork the socket dials (`null`: the live target). Scope, persona and `Origin` stay canonical either way. */
  readonly forkDial: RuntimeForkDial | null
}
/** A `kovo.ws` hop on the broker: re-enter the round's held lease (its worker + token) or take a per-hop lease. */
export type V9WsQuiesce =
  | { readonly kind: 'hop_lease' }
  | { readonly kind: 'round_lease'; readonly hold: V9QuiesceHold }
/**
 * The seam's brokered WebSocket port (sandbox `kovo.ws`): `CodingProveHostOptions.sendWebsocket` once the seam's round
 * custody binds a `round_lease` to the round broker's worker (`createSeamRoundCustody`).
 */
export type V9WebSocketTransport = (
  persona: string | null,
  req: BrokerWebsocketRequest,
  quiesce: V9WsQuiesce,
  /** The prove host's host-minted round exchange id: the conversation's one run fact is recorded under it. */
  exchangeId: string,
  /** The round's session key (`RoundState.session`): its messages share the round's one egress judge. */
  round: string,
  /** The lab fork the conversation dials (`null`: the live target). */
  forkDial: RuntimeForkDial | null,
  /** Who runs the round: the conversation rides the session jar of that worker's assignment, like its HTTP hops. */
  caller: RuntimeRoundCaller,
) => Promise<BrokerWebsocketResult>
/** The broker's one WebSocket exchange entry (`RequestBroker.probeWebsocket`, over the live `BrokerWsSession`). */
export interface V9WebSocketCapableBroker {
  probeWebsocket(
    req: BrokerWebsocketSend,
    grant: Grant,
    signal: AbortSignal,
  ): Promise<BrokerWebsocketResult>
}
/** A refused seam WebSocket request (thrown before any dial); `code` is the structured reason. */
export class V9WebSocketRefused extends Error {
  readonly code: string
  /** The open circuit that refused it (`brokerCircuitOutcomeIn` reads it); `null`: none did. */
  readonly circuit: BrokerCircuitOutcome | null
  constructor(code: string, message: string, circuit: BrokerCircuitOutcome | null) {
    super(message)
    this.name = 'V9WebSocketRefused'
    this.code = code
    this.circuit = circuit
  }
}
/** A conversation whose address Kovo did not ask, as the port refuses it. */
export function wsNotAsked(why: HostNotAsked): V9WebSocketRefused {
  const { kind, origin, reason } = why
  const refused = (code: string, text: string) =>
    new V9WebSocketRefused(code, `${text}: ${origin}`, circuitOfNotAsked(why))
  switch (kind) {
    case 'quarantined':
      return refused('HOST_QUARANTINED', 'Host quarantined after consecutive timeouts')
    case 'untracked':
      return refused('BROKER_CIRCUIT_OPEN', `Host not asked (${reason})`)
    case 'unreadable':
      return refused('BROKER_DENIED', `Host not asked (${reason})`)
    default:
      return assertNever(kind, 'HostNotAsked')
  }
}
export function buildPathAndQuery(path: string, query?: Readonly<Record<string, string>>): string {
  const raw = typeof path === 'string' ? path.trim() : ''
  const base = raw.length === 0 ? '/' : raw.startsWith('/') ? raw : `/${raw}`
  if (base.startsWith('//'))
    throw new TypeError(`Invalid protocol-relative path: ${base.slice(0, 80)}`)
  if (!query || Object.keys(query).length === 0) return base
  const u = new URL(base, 'http://kovo.local')
  for (const [k, v] of Object.entries(query)) u.searchParams.set(k, String(v))
  return `${u.pathname}${u.search}`
}
export async function executeV9BrokerWebSocket(
  broker: V9WebSocketCapableBroker,
  grant: Grant,
  signal: AbortSignal,
  secrets: readonly NamedSecret[],
  req: V9WebSocketRequest,
): Promise<BrokerWebsocketResult> {
  const persona = req.principalId ? grant.personas?.get(req.principalId) : undefined
  const usePersona = persona !== undefined
  const vaultNames = personaVaultHeaderNames(persona, req.origin)
  const headers = Object.fromEntries(
    Object.entries(req.headers ?? {}).filter(
      ([k]) => !usePersona || !isPersonaOwnedHeader(k.toLowerCase(), vaultNames),
    ),
  )
  assertV9BrokerAdmissible(
    grant.personas,
    req.origin,
    usePersona ? req.principalId : undefined,
    headers,
  )
  const wsPath = stripSyntheticOperationFragment(req.path)
  if (!wsPath.ok) throw new SyntheticWireTargetError(wsPath)
  return broker.probeWebsocket(
    {
      origin: req.origin,
      pathAndQuery: buildPathAndQuery(wsPath.path, req.query),
      originHeader: req.originHeader ?? req.origin,
      headers,
      ...(usePersona && req.principalId ? { persona: req.principalId } : {}),
      ...(req.subprotocols ? { subprotocols: [...req.subprotocols] } : {}),
      ...(req.sendMessages ? { sendMessages: [...req.sendMessages] } : {}),
      ...(req.graphqlSubscription ? { graphqlSubscription: req.graphqlSubscription } : {}),
      ...(req.maxFrames !== undefined ? { maxFrames: req.maxFrames } : {}),
      ...(req.maxBytes !== undefined ? { maxBytes: req.maxBytes } : {}),
      ...(req.timeoutMs !== undefined ? { timeoutMs: req.timeoutMs } : {}),
      // A proof round's WS hop re-enters its held lease (never waits on its own exclusive hold).
      ...(req.quiesce.kind === 'round_lease'
        ? {
            quiesceHold: {
              workerId: req.quiesce.hold.assignmentId,
              leaseToken: req.quiesce.hold.leaseToken,
            },
          }
        : {}),
      ...wsHostHooksOf(req),
      custody: {
        kind: 'run',
        ...{ runId: req.runId, assignmentId: req.assignmentId },
        ...{ roundId: roundSessionBrokerHandle(req.round), lane: null },
        ...{ allowSessionDestructive: false, forkDial: req.forkDial },
      },
      secrets,
    },
    grant,
    signal,
  )
}
