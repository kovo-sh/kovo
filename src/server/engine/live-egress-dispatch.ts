/**
 * The live egress side of the run's two-phase origin dispatch ledger (`prove-origin-dispatch-ledger.ts`): one dispatch
 * per brokered HTTP request, opened `queued` at send and admitted by the broker's origin quiesce barrier hook
 * (`onQuiesceAdmitted`), so a request parked behind another worker's exclusive hold never bounds that worker's window.
 * A fact that lands on a dispatch the barrier never admitted keeps its fail-closed send-time mark and is surfaced as a
 * `coding_prove.quiesce.dispatch_recorded_unadmitted` run event (a transport circumventing the barrier hook, never silent).
 * A `kovo.ws` conversation opens its own `WS` dispatch through the shared `sendRecordedWsConversation` primitive
 * ({@link wsConversationCustody}).
 */
import type {
  BrokerExchangeResult,
  BrokerHttpRequest,
  Grant,
} from '../boundary/transport/broker.ts'
import { egressUniverseOf } from '../core/ids/exchange-universe.ts'
import type { RuntimeForkDial } from '../core/ports/kovo-scan-runtime-http.ts'
import type { HostExchangeFact, HostFactLog } from '../host-fact-log.ts'
import type { NamedSecret } from '../redact.ts'
import {
  DISPATCH_RECORDED_UNADMITTED_EVENT,
  originDispatchLedgerOf,
  type OriginDispatch,
} from '../verify/coding-prove/prove-origin-dispatch-ledger.ts'
import type { WsConversationCustody } from '../verify/coding-prove/prove-ws-fact.ts'
import { stripNamedSecrets } from './exchange-custody-helpers.ts'
import type { LiveRunGraph } from './live-bootstrap.ts'

export interface EgressDispatchScope {
  readonly host: Pick<LiveRunGraph, 'storage' | 'broker'> & { readonly signal: AbortSignal }
  readonly run: { readonly id: string }
  readonly assignmentId: string
  readonly grant: Grant
  readonly factLog?: HostFactLog
}

/**
 * Open the run ledger's dispatch for `brokerReq` into `slot` (`null` without a run fact log: nothing to bound), then
 * send it through the broker with the barrier admission hook. The caller records into and settles `slot.dispatch`.
 */
export function sendEgressDispatch(
  e: EgressDispatchScope,
  brokerReq: BrokerHttpRequest,
  slot: { dispatch: OriginDispatch | null },
): Promise<BrokerExchangeResult> {
  const dispatch = e.factLog ? surfacedDispatch(e, e.factLog, brokerReq) : null
  slot.dispatch = dispatch
  const onQuiesceAdmitted = (): void => dispatch?.admitted()
  return e.host.broker.executeHttp({ ...brokerReq, onQuiesceAdmitted }, e.grant, e.host.signal)
}

function surfacedDispatch(
  e: EgressDispatchScope,
  factLog: HostFactLog,
  { origin, method, forkDial }: BrokerHttpRequest,
): OriginDispatch {
  const dispatch = originDispatchLedgerOf(factLog).dispatch(
    origin,
    method,
    egressUniverseOf(forkDial),
  )
  return {
    admitted: dispatch.admitted,
    landed: dispatch.landed,
    settle: dispatch.settle,
    recorded: fact => {
      const outcome = dispatch.recorded(fact)
      if (outcome === 'recorded_unadmitted')
        surfaceRecordedUnadmitted(e, { ...fact, origin, method })
      return outcome
    },
  }
}

function surfaceRecordedUnadmitted(
  e: EgressDispatchScope,
  fact: Pick<HostExchangeFact, 'exchangeId' | 'origin' | 'method'>,
): void {
  e.host.storage.event(
    e.run.id,
    DISPATCH_RECORDED_UNADMITTED_EVENT,
    'dispatch recorded without origin quiesce admission; send-time mark kept (fail closed)',
    {
      assignmentId: e.assignmentId,
      exchangeId: fact.exchangeId,
      origin: fact.origin,
      method: fact.method,
    },
  )
}

/**
 * One seam `kovo.ws` conversation's run-fact custody for the shared `sendRecordedWsConversation` primitive (the WS
 * side of this ledger): its one `WS` fact is recorded under the prove host's round id with the grant persona's tenant
 * and privilege, persona secrets stripped; a fact landing on a dispatch the barrier never admitted is surfaced exactly
 * like an HTTP hop's (never silent).
 */
export function wsConversationCustody(
  e: EgressDispatchScope & { readonly secrets: readonly NamedSecret[] },
  actor: string | null,
  exchangeId: string,
  forkDial: RuntimeForkDial | null,
): WsConversationCustody {
  const pRec = actor ? e.grant.personas?.get(actor) : undefined
  return {
    factLog: e.factLog ?? null,
    universe: egressUniverseOf(forkDial), // the very dial `executeV9BrokerWebSocket` stamps
    exchangeId,
    actor,
    actorTenant: pRec?.tenantRef ?? null,
    actorPrivilege: pRec?.privilege ?? null,
    clean: v => stripNamedSecrets(v, e.secrets),
    credentialSecrets: e.secrets,
    onAnonCredentialBlanked: frames =>
      e.host.storage.event(
        e.run.id,
        'broker.ws_anon_credential_blanked',
        'anonymous WebSocket frames carried attested persona credential bytes; blanked before the dial',
        { assignmentId: e.assignmentId, exchangeId, frames },
      ),
    onRecordedUnadmitted: fact => surfaceRecordedUnadmitted(e, fact),
  }
}
