/**
 * `kovo.ws` conversations in the run fact log (`layer: verify`). The broker's one-shot WebSocket wire has no recording
 * transport (unlike `kovo.http`, whose hops the run transport stamps with a fact-log id), so a WS round exchange was
 * absent from the run log: any proof window holding one (a GraphQL-over-WS readback, a WS probe or its anonymous
 * control) could not be bounded by fact-log `seq` and failed closed as `origin_unquiesced`
 * (`intervening_mutations_not_excluded`), and sibling rounds never saw it as a prior-run candidate.
 *
 * The prove host records the conversation it observed itself (host-minted id, broker-redacted frames, the upgrade
 * status), after the conversation settled, so its `seq` orders it among the run's hops; `WS` is never a replay-safe
 * read, so it advances the origin mutation epoch like any other own mutating hop. Never target-supplied.
 * Its `seq` also advances the run's dispatch-order high-water (as the live egress does for its WS facts), so a foreign
 * dispatch abandoned after a WS anchor landed is stamped as settled after it and stays inside the proof window.
 */
import type { HostFactLog } from '../../host-fact-log.ts'
import { originDispatchLedgerOf } from './prove-origin-dispatch-ledger.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

/** Record one settled `kovo.ws` round exchange into the run fact log (idempotent on its host-minted id). */
export function recordWsConversationFact(
  factLog: HostFactLog,
  ex: RecordedProveExchange,
  durationMs: number,
): void {
  const fact = factLog.recordExchange({
    exchangeId: ex.exchangeId,
    op: 'ws',
    method: ex.method,
    url: new URL(ex.pathAndQuery, ex.origin).href,
    origin: ex.origin,
    pathAndQuery: ex.pathAndQuery,
    // `0` is the recorded view of a dial that never reached an upgrade status: unknown, so it may have committed.
    status: ex.status > 0 ? ex.status : null,
    responseHeaders: ex.responseHeaders,
    rawRequestBody: typeof ex.requestBody === 'string' ? ex.requestBody : null,
    rawResponseBody: ex.responseBody ?? null,
    actor: ex.actorPersona,
    actorTenant: ex.actorTenant,
    durationMs,
  })
  originDispatchLedgerOf(factLog).observe(fact)
}
