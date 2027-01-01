/**
 * A `kovo.ws` conversation recorded into the run fact log (`sendRecordedWsConversation`) advances the run's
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
import { originQuiesceReject } from '../src/server/kernel/support/tenancy-window-soundness.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import {
  judgedQuiesceSpan,
  proveOriginQuiesceWindow,
  type ProveQuiesceWindow,
  NO_SIGN_IN_CREDIT,
} from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { isFactResponseBinary } from '../src/server/verify/fact-response-custody.ts'
import { sendRecordedWsConversation } from '../src/server/verify/coding-prove/prove-ws-fact.ts'
import { recordedWsHeaders } from './helpers/recorded-ws-headers.ts'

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

/** One settled `kovo.ws` conversation recorded through the shared primitive (the barrier admits it). */
async function recordWsConversation(
  log: HostFactLog,
  ex: RecordedProveExchange,
  opcodes: Readonly<Record<'sent' | 'received', 'text' | 'binary'>> = {
    sent: 'text',
    received: 'text',
  },
): Promise<void> {
  const custody = {
    factLog: log,
    exchangeId: ex.exchangeId,
    actor: ex.actorPersona,
    actorTenant: null,
    actorPrivilege: null,
    clean: (t: string) => t,
    credentialSecrets: [],
    onAnonCredentialBlanked: () => undefined,
    universe: { kind: 'canonical' } as const,
    onRecordedUnadmitted: () => assert.fail('the barrier admitted the conversation'),
  }
  const req = { origin: ORIGIN, pathAndQuery: ex.pathAndQuery, originHeader: ORIGIN }
  await sendRecordedWsConversation(custody, req, async sent => {
    sent.onQuiesceAdmitted?.()
    const frame = (direction: 'sent' | 'received', data: string) => ({
      direction,
      opcode: opcodes[direction],
      data,
      bytes: data.length,
      timestamp: 0,
    })
    return {
      origin: sent.origin,
      pathAndQuery: sent.pathAndQuery,
      personaHandle: null,
      originHeader: ORIGIN,
      requestHeaders: recordedWsHeaders({ origin: ORIGIN }),
      connected: true,
      upgradeStatus: 101,
      upgradeHeaders: recordedWsHeaders(),
      subprotocol: null,
      sentFrames: 1,
      receivedFrames: 1,
      totalBytes: 0,
      frames: [frame('sent', ex.requestBody ?? ''), frame('received', ex.responseBody ?? '')],
      graphqlWs: null,
      truncatedFrames: 0,
      truncatedBytes: 0,
      captureTruncated: false,
      originAttestation: null,
      closeFrameReceived: false,
      closeCode: null,
      closeReason: null,
      error: null,
      durationMs: 5,
    }
  })
}

/** One live-egress hop through the run's dispatch ledger (as `createV9BrokerTransport` records it). */
function liveHop(log: HostFactLog, exchangeId: string): void {
  const dispatch = originDispatchLedgerOf(log).dispatch(ORIGIN, 'GET', { kind: 'canonical' })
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

  it('a foreign mutation abandoned after the WS anchor landed counts in the all-WS window', async () => {
    const log = new HostFactLog()
    liveHop(log, 'live-1') // last live-egress fact: seq M
    const sibling = originDispatchLedgerOf(log).dispatch(ORIGIN, 'POST', { kind: 'canonical' })
    sibling.admitted() // admitted at the quiesce barrier: dispatchedAfterSeq = M, on the wire
    await recordWsConversation(log, setup) // WS anchor: seq N > M
    await recordWsConversation(log, probe)
    sibling.settle() // tarpit timeout after the anchor landed: may have committed
    const [abandoned] = originDispatchLedgerOf(log).unrecorded()
    assert.equal(abandoned?.settledAfterSeq, log.getExchange('ws-probe')!.seq)
    const proof = proofOf(
      proveOriginQuiesceWindow(recorded(log), round, judgedQuiesceSpan(round), {
        inScopeOrigins: new Set(),
        signInCredit: NO_SIGN_IN_CREDIT,
        leaseWindowOf: () => ({ kind: 'hop_lease' }),
      }),
    )
    assert.equal(proof?.kind === 'broker_origin_quiesced' && proof.foreignMutationsInWindow, 1)
    assert.equal(originQuiesceReject(proof!, 'write'), 'foreign_mutations_in_window')
  })

  it('clean twin: a foreign mutation abandoned before the WS anchor, or no foreign traffic, stays quiesced', async () => {
    const log = new HostFactLog()
    liveHop(log, 'live-1')
    const early = originDispatchLedgerOf(log).dispatch(ORIGIN, 'POST', { kind: 'canonical' })
    early.admitted()
    early.settle() // admitted, then abandoned before the anchor landed
    await recordWsConversation(log, setup)
    await recordWsConversation(log, probe)
    const proof = proofOf(
      proveOriginQuiesceWindow(recorded(log), round, judgedQuiesceSpan(round), {
        inScopeOrigins: new Set(),
        signInCredit: NO_SIGN_IN_CREDIT,
        leaseWindowOf: () => ({ kind: 'hop_lease' }),
      }),
    )
    assert.equal(proof?.kind === 'broker_origin_quiesced' && proof.foreignMutationsInWindow, 0)
    assert.equal(originQuiesceReject(proof!, 'write'), null)
  })
})

it('a conversation is binary custody only when the target sent a binary frame', async () => {
  const log = new HostFactLog()
  for (const [id, sent, received] of [
    ['ws-text', 'text', 'text'],
    ['ws-up', 'binary', 'text'],
    ['ws-down', 'text', 'binary'],
  ] as const)
    await recordWsConversation(log, wsExchange(id, 'AAEC'), { sent, received })
  const stamped = ['ws-text', 'ws-up', 'ws-down'].filter(id =>
    isFactResponseBinary(log.getExchange(id)!),
  )
  assert.deepEqual(stamped, ['ws-down'])
})
