/**
 * The live egress side of the run's two-phase origin dispatch ledger (`prove-origin-dispatch-ledger.ts`): one dispatch
 * per brokered HTTP request, opened `queued` at send and admitted by the broker's origin quiesce barrier hook
 * (`onQuiesceAdmitted`), so a request parked behind another worker's exclusive hold never bounds that worker's window.
 * A fact that lands on a dispatch the barrier never admitted keeps its fail-closed send-time mark and is surfaced as a
 * `coding_prove.quiesce.dispatch_recorded_unadmitted` run event (a transport bypassing the barrier hook, never silent).
 */
import type {
  BrokerExchangeResult,
  BrokerHttpRequest,
  Grant,
} from '../boundary/transport/broker.ts'
import type { HostFactLog } from '../host-fact-log.ts'
import {
  DISPATCH_RECORDED_UNADMITTED_EVENT,
  originDispatchLedgerOf,
  type OriginDispatch,
} from '../verify/coding-prove/prove-origin-dispatch-ledger.ts'
import type { LiveRunGraph } from './live-bootstrap.ts'

export interface EgressDispatchScope {
  readonly host: Pick<LiveRunGraph, 'storage' | 'broker' | 'signal'>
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
  { origin, method }: BrokerHttpRequest,
): OriginDispatch {
  const dispatch = originDispatchLedgerOf(factLog).dispatch(origin, method)
  return {
    admitted: dispatch.admitted,
    settle: dispatch.settle,
    recorded: fact => {
      const outcome = dispatch.recorded(fact)
      if (outcome === 'recorded_unadmitted') {
        e.host.storage.event(
          e.run.id,
          DISPATCH_RECORDED_UNADMITTED_EVENT,
          'dispatch recorded without origin quiesce admission; send-time mark kept (fail closed)',
          { assignmentId: e.assignmentId, exchangeId: fact.exchangeId, origin, method },
        )
      }
      return outcome
    },
  }
}
