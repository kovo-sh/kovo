/**
 * The ONE `kovo.ws` exchange-recording primitive (`layer: verify`), shared by the prove host (its round exchange view)
 * and the live egress (the run fact log). The broker's one-shot WebSocket wire has no recording transport (unlike
 * `kovo.http`, whose hops the run transport stamps with a fact-log id), so the egress records the conversation here:
 *
 * - **Wire request.** The upgrade request view is the header set the broker actually put on the wire
 *   (`BrokerWebsocketResult.requestHeaders`: canonicalized caller headers with handles resolved, the pinned `Origin`,
 *   redacted persona credentials), never the planned request, whose persona-owned headers the egress drops and whose
 *   caller headers the broker re-canonicalizes; the tenancy kernel's anti-reflection / handle-redemption checks see
 *   exactly the request parts the probe carried.
 * - **Dispatch order.** The conversation opens a `WS` dispatch on the run's origin dispatch ledger BEFORE the broker call,
 *   is admitted by the broker's origin quiesce barrier hook, closes on its recorded fact and always settles, exactly as
 *   the broker barrier gates it (a mutating `WS` hop). A sibling conversation admitted inside a proof window therefore
 *   counts as a foreign mutation whether it settled, is still in flight, or was abandoned on a transport failure; one
 *   parked before the barrier and refused there never reached the target and leaves no trace.
 * - **One fact, one id.** The fact is recorded under the caller's exchange id (the prove host's host-minted round id),
 *   `WS` is never a replay-safe read, and the target-authored `x-kovo-exchange-id` upgrade header is dropped (SL4-04).
 */
import type {
  BrokerWebsocketRequest,
  BrokerWebsocketResult,
} from '../../boundary/transport/broker-ws.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import { joinWsFrameTexts } from '../../protocol/operation-ir.ts'
import { originDispatchLedgerOf } from './prove-origin-dispatch-ledger.ts'
import { liveExchangeWallClock } from './support/host-tenancy-helpers.ts'

/** Recorded method of a `kovo.ws` conversation (round exchange and run fact). */
export const WS_EXCHANGE_METHOD = 'WS'

/** Host-stamped fact-log id header; on a WS upgrade response it is target-authored and dropped. */
const EXCHANGE_ID_HEADER = 'x-kovo-exchange-id'

/**
 * A `kovo.ws` conversation's planned upgrade headers (the caller headers plus the pinned `Origin`): the script-facing
 * raw view only. The recorded wire view is the broker's `BrokerWebsocketResult.requestHeaders`.
 */
export function wsUpgradeRequestHeaders(
  req: Pick<BrokerWebsocketRequest, 'headers' | 'originHeader'>,
): Record<string, string> {
  return { ...req.headers, ...(req.originHeader ? { origin: req.originHeader } : {}) }
}

/** The upgrade response headers minus the target-authored exchange-id header (never a host fact-log id). */
export function wsUpgradeResponseHeaders(res: BrokerWebsocketResult): Record<string, string> {
  const { [EXCHANGE_ID_HEADER]: _targetExchangeId, ...headers } = res.upgradeHeaders
  return headers
}

/** Joined frame texts of one direction (the recorded body of a `kovo.ws` conversation). */
export function wsFrameTexts(res: BrokerWebsocketResult, dir: 'sent' | 'received'): string[] {
  return res.frames.filter(f => f.direction === dir).map(f => f.data)
}

/** Who sent one conversation, and how its recorded strings are scrubbed of persona secrets. */
export interface WsConversationCustody {
  /** The run fact log (`null`: nothing to bound, the conversation is sent unrecorded). */
  readonly factLog: HostFactLog | null
  /** Host-minted fact-log id (the prove host's round exchange id). */
  readonly exchangeId: string
  readonly actor: string | null
  readonly actorTenant: string | null
  readonly actorPrivilege: string | null
  /** Strip persona secrets from every recorded string. */
  readonly clean: (text: string) => string
  /** The fact closed a dispatch the barrier never admitted (send-time mark kept, fail closed): surface it. */
  readonly onRecordedUnadmitted: (fact: Readonly<HostExchangeFact>) => void
}

/**
 * Send one `kovo.ws` conversation under its own `WS` dispatch of the run ledger and record its single run fact.
 * `send` receives the request with the barrier admission hook attached; a throw settles the dispatch (an admitted one
 * is retained as abandoned: it may have committed on the target) and rethrows.
 */
export async function sendRecordedWsConversation(
  custody: WsConversationCustody,
  req: BrokerWebsocketRequest,
  send: (req: BrokerWebsocketRequest) => Promise<BrokerWebsocketResult>,
): Promise<BrokerWebsocketResult> {
  const { factLog } = custody
  if (!factLog) return send(req)
  const dispatch = originDispatchLedgerOf(factLog).dispatch(req.origin, WS_EXCHANGE_METHOD)
  try {
    const sentAtMs = Date.now()
    const res = await send({ ...req, onQuiesceAdmitted: dispatch.admitted })
    const fact = factLog.recordExchange(wsFactInput(custody, res, sentAtMs))
    if (dispatch.recorded(fact) === 'recorded_unadmitted') custody.onRecordedUnadmitted(fact)
    return res
  } finally {
    dispatch.settle()
  }
}

function wsFactInput(
  c: WsConversationCustody,
  res: BrokerWebsocketResult,
  sentAtMs: number,
): Parameters<HostFactLog['recordExchange']>[0] {
  const cleanAll = (h: Record<string, string>) =>
    Object.fromEntries(Object.entries(h).map(([k, v]) => [k, c.clean(v)]))
  const clock = liveExchangeWallClock({ sentAtMs, durationMs: res.durationMs })
  return {
    exchangeId: c.exchangeId,
    op: 'ws',
    method: WS_EXCHANGE_METHOD,
    url: new URL(res.pathAndQuery, res.origin).href,
    origin: res.origin,
    pathAndQuery: res.pathAndQuery,
    // No upgrade status is unknown (the dial may still have committed): never a recorded `0`.
    status: res.upgradeStatus !== null && res.upgradeStatus > 0 ? res.upgradeStatus : null,
    requestHeaders: cleanAll(res.requestHeaders),
    rawRequestBody: c.clean(joinWsFrameTexts(wsFrameTexts(res, 'sent'))),
    responseHeaders: cleanAll(wsUpgradeResponseHeaders(res)),
    rawResponseBody: c.clean(joinWsFrameTexts(wsFrameTexts(res, 'received'))),
    actor: c.actor,
    actorTenant: c.actorTenant,
    actorPrivilege: c.actorPrivilege,
    sessionRole: 'websocket',
    durationMs: res.durationMs,
    startedAt: clock.startedAt,
    endedAt: clock.endedAt,
  }
}
