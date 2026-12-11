/**
 * A `kovo.ws` conversation recorded into the run fact log (`recordWsConversationFact`) advances the run's
 * dispatch-order high-water mark, so a sibling's foreign mutation abandoned (transport failure) AFTER a WS anchor
 * landed is stamped as settled after that anchor and is counted inside an all-WS proof window (fail closed:
 * `foreign_mutations_in_window`). Clean twin: a foreign mutation abandoned BEFORE the WS anchor landed stays outside
 * the window, and an all-WS window with no foreign traffic proves quiesced.
 *
 * Defensive QA verification only: host-minted fixture facts, no network.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { HostFactLog } from '../src/server/host-fact-log.ts'
import { originQuiesceReject } from '../src/server/kernel/oracles/tenancy-window-soundness.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import {
  proveOriginQuiesceWindow,
  type ProveQuiesceWindow,
} from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { recordWsConversationFact } from '../src/server/verify/coding-prove/prove-ws-fact.ts'

const ORIGIN = 'http://127.0.0.1:4101'

function wsExchange(id: string, frames: string): RecordedProveExchange {
  return {
    exchangeId: id,
    seq: 0,
    origin: ORIGIN,
    method: 'WS',
    path: '/graphql',
    pathAndQuery: '/graphql',
    query: {},
    rawRequestUrl: `${ORIGIN}/graphql`,
    rawRequestHeaders: {},
    rawRequestBody: frames,
    requestHeaders: {},
    requestBody: frames,
    requestJson: undefined,
    status: 101,
    responseHeaders: {},
    responseBody: '{"type":"next"}',
    responseJson: undefined,
    actorPersona: 'org_a_owner',
    actorTenant: null,
    actorRole: null,
    credentialFingerprint: null,
    usedHandles: [],
  }
}

/** One live-egress hop through the run's dispatch ledger (as `createV9BrokerTransport` records it). */
function liveHop(log: HostFactLog, exchangeId: string): void {
  const dispatch = originDispatchLedgerOf(log).dispatch(ORIGIN, 'GET')
  dispatch.recorded(
    log.recordExchange({
      exchangeId,
      method: 'GET',
      origin: ORIGIN,
      pathAndQuery: '/api/me',
      status: 200,
    }),
  )
  dispatch.settle()
}

const recorded = (factLog: HostFactLog) =>
  ({ kind: 'recorded', factLog, recordedIds: new Set<string>() }) as const

const proofOf = (w: ProveQuiesceWindow) => {
  assert.equal(w.kind, 'run_window')
  return w.kind === 'run_window' ? w.proof : null
}

describe('kovo.ws facts advance the dispatch-order high-water mark', () => {
  const setup = wsExchange('ws-setup', '{"type":"subscribe","id":"1"}')
  const probe = wsExchange('ws-probe', '{"type":"subscribe","id":"2"}')
  const round = [setup, probe]

  it('a foreign mutation abandoned after the WS anchor landed counts in the all-WS window', () => {
    const log = new HostFactLog()
    liveHop(log, 'live-1') // last live-egress fact: seq M
    const sibling = originDispatchLedgerOf(log).dispatch(ORIGIN, 'POST')
    sibling.admitted() // admitted at the quiesce barrier: dispatchedAfterSeq = M, on the wire
    recordWsConversationFact(log, setup, 5) // WS anchor: seq N > M
    recordWsConversationFact(log, probe, 5)
    sibling.settle() // tarpit timeout after the anchor landed: may have committed
    const [abandoned] = originDispatchLedgerOf(log).unrecorded()
    assert.equal(abandoned?.settledAfterSeq, log.getExchange('ws-probe')!.seq)
    const proof = proofOf(proveOriginQuiesceWindow(recorded(log), round, round))
    assert.equal(proof?.kind === 'broker_origin_quiesced' && proof.foreignMutationsInWindow, 1)
    assert.equal(originQuiesceReject(proof!, 'write'), 'foreign_mutations_in_window')
  })

  it('clean twin: a foreign mutation abandoned before the WS anchor, or no foreign traffic, stays quiesced', () => {
    const log = new HostFactLog()
    liveHop(log, 'live-1')
    const early = originDispatchLedgerOf(log).dispatch(ORIGIN, 'POST')
    early.admitted()
    early.settle() // admitted, then abandoned before the anchor landed
    recordWsConversationFact(log, setup, 5)
    recordWsConversationFact(log, probe, 5)
    const proof = proofOf(proveOriginQuiesceWindow(recorded(log), round, round))
    assert.equal(proof?.kind === 'broker_origin_quiesced' && proof.foreignMutationsInWindow, 0)
    assert.equal(originQuiesceReject(proof!, 'write'), null)
  })
})
