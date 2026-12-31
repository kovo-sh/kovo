/**
 * `kovo.ws` run fact-log identity across proof calls: one prove host and one run fact log serve every proof call of a
 * run, and each call's rounds restart their exchange `seq` at 0. Two proof calls at the same round must each land
 * their own WS conversation in the run log (distinct host-minted ids, their own actor), and the run log refuses an id
 * collision that carries different content instead of resolving it to the earlier, unrelated fact. Clean twin: the
 * same fact re-recorded under its own id stays idempotent.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type {
  BrokerWebsocketRequest,
  BrokerWebsocketResult,
} from '../src/server/boundary/transport/broker-ws.ts'
import { HostFactLog, type HostExchangeFact } from '../src/server/host-fact-log.ts'
import { runProveWebsocket } from '../src/server/verify/coding-prove/prove-ws-dispatch.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { releaseRoundQuiesce } from '../src/server/verify/coding-prove/prove-round-origin-lease.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import {
  judgedQuiesceSpan,
  proveOriginQuiesceWindow,
  quiesceWindowReject,
  NO_SIGN_IN_CREDIT,
} from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { recordingWsSend } from './helpers/recording-ws-send.ts'
import { recordedWsHeaders } from './helpers/recorded-ws-headers.ts'

const ORIGIN = 'http://127.0.0.1:4311'

function wsResult(req: BrokerWebsocketRequest): BrokerWebsocketResult {
  const sent = (req.sendMessages ?? []).map(m => (typeof m === 'string' ? m : m.binaryBase64))
  const frame = (direction: 'sent' | 'received', data: string) => ({
    direction,
    opcode: 'text' as const,
    data,
    bytes: Buffer.byteLength(data),
    timestamp: 0,
  })
  return {
    origin: req.origin,
    pathAndQuery: req.pathAndQuery,
    personaHandle: null,
    originHeader: req.originHeader ?? null,
    requestHeaders: recordedWsHeaders({
      ...req.headers,
      ...(req.originHeader ? { origin: req.originHeader } : {}),
    }),
    connected: true,
    upgradeStatus: 101,
    upgradeHeaders: recordedWsHeaders(),
    subprotocol: null,
    sentFrames: sent.length,
    receivedFrames: 1,
    totalBytes: 0,
    frames: [...sent.map(d => frame('sent', d)), frame('received', '{"type":"ack"}')],
    graphqlWs: null,
    truncatedFrames: 0,
    truncatedBytes: 0,
    captureTruncated: false,
    originAttestation: null,
    closeFrameReceived: false,
    closeCode: null,
    closeReason: null,
    error: null,
    durationMs: 1,
  }
}

function runHost(factLog: HostFactLog) {
  return buildProveHostCore({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds: new Set() }),
    runId: 'run-wsid',
    targetOrigin: ORIGIN,
    send: async () => ({ status: 200, headers: {}, body: '{}' }),
    personas: attestedPersonas([
      { id: 'alice', tenant: 't1', role: 'member', authenticated: true, routingHeaders: {} },
      { id: 'bob', tenant: 't2', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    sendWebsocket: {
      kind: 'bound',
      send: recordingWsSend(factLog, async (_persona, req) => wsResult(req)),
    },
  })
}

/** One proof call's round 1, opened with the host's run-unique session counter value (as `CodingProveHost` does). */
function proofCallRound(core: ReturnType<typeof runHost>, sessionSeq: number) {
  return openRoundSandbox(
    core,
    sessionSeq,
    1,
    { args: {} },
    new Set(),
    new Map(),
    [],
    PROOF_ROUND_IO,
    null,
  ).state
}

/** A live-egress HTTP hop of a tenancy proof round, recorded into the run log as the recording transport does. */
function httpHop(log: HostFactLog, id: string, method: string, actor: string, status: number) {
  return log.recordExchange({
    exchangeId: id,
    method,
    origin: ORIGIN,
    pathAndQuery: '/notes/n1',
    status,
    actor,
  })
}

/** The round's own recorded view of a run-log hop (the window resolves members by id, method, origin and path). */
function memberOf(f: Readonly<HostExchangeFact>): RecordedProveExchange {
  return {
    exchangeId: f.exchangeId,
    seq: f.seq,
    origin: f.origin,
    method: f.method,
    path: f.pathAndQuery,
    pathAndQuery: f.pathAndQuery,
    query: {},
    rawRequestUrl: f.pathAndQuery,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: f.status ?? 0,
    responseHeaders: {},
    responseBody: '',
    responseJson: undefined,
    actorPersona: f.actor ?? '',
    actorTenant: null,
    actorRole: null,
    credentialFingerprint: null,
    usedHandles: [],
  }
}

describe('kovo.ws fact-log ids are unique per proof call', () => {
  test('two proof calls at the same round each record their own WS conversation', async () => {
    const log = new HostFactLog()
    const core = runHost(log)
    const callA = proofCallRound(core, 1)
    await runProveWebsocket(core, ['alice', { url: '/graphql', messages: [{ op: 'a' }] }], callA)
    // The host releases a round's origin quiesce at round teardown; sibling proof calls' rounds serialize behind it.
    releaseRoundQuiesce(core, callA.session)
    const callB = proofCallRound(core, 2)
    await runProveWebsocket(core, ['bob', { url: '/graphql', messages: [{ op: 'b' }] }], callB)
    releaseRoundQuiesce(core, callB.session)

    const [a, b] = [callA.exchanges[0]!, callB.exchanges[0]!]
    assert.notEqual(a.exchangeId, b.exchangeId, 'host-minted WS ids are run-unique')
    const actors = [a, b].map(ex => log.getExchange(ex.exchangeId)?.actor)
    assert.deepEqual(
      actors,
      ['alice', 'bob'],
      `run log WS facts (${a.exchangeId} / ${b.exchangeId})`,
    )
    assert.ok(log.getExchange(b.exchangeId)?.rawRequestBody?.includes('"b"'), "B's own frames")
  })

  test('the run log refuses an id collision with different content; an identical re-record stays idempotent', () => {
    const log = new HostFactLog()
    const input = {
      exchangeId: 'run-wsid:dup',
      op: 'ws',
      method: 'WS',
      origin: ORIGIN,
      pathAndQuery: '/graphql',
      status: 101,
      rawRequestBody: '{"op":"a"}',
      rawResponseBody: '{"type":"ack"}',
      actor: 'alice',
    }
    const first = log.recordExchange(input)
    assert.equal(log.recordExchange({ ...input }), first, 'clean twin: same content, same fact')
    assert.throws(
      () => log.recordExchange({ ...input, actor: 'bob', rawRequestBody: '{"op":"b"}' }),
      /exchange id collision/,
    )
    assert.equal(log.size, 1)
    assert.equal(log.getExchange('run-wsid:dup')?.actor, 'alice')
  })

  test("a sibling call's WS mutation inside a tenancy proof window is never dropped as an id collision", async () => {
    const log = new HostFactLog()
    const core = runHost(log)
    // An earlier proof call's WS conversation at round 1 (before the tenancy window opens).
    const callA = proofCallRound(core, 1)
    await runProveWebsocket(core, ['alice', { url: '/graphql', messages: [{ op: 'a' }] }], callA)
    releaseRoundQuiesce(core, callA.session)
    // Tenancy proof window: bob's anchor write ... alice's cross-tenant readback. A sibling proof call's WS
    // conversation (never a replay-safe read: a mutation) lands in between at ITS round 1.
    const anchor = httpHop(log, 'run-wsid:anchor', 'POST', 'bob', 201)
    const callB = proofCallRound(core, 2)
    await runProveWebsocket(core, ['bob', { url: '/graphql', messages: [{ op: 'b' }] }], callB)
    releaseRoundQuiesce(core, callB.session)
    const readback = httpHop(log, 'run-wsid:readback', 'GET', 'alice', 200)

    const members = [anchor, readback].map(memberOf)
    const window = proveOriginQuiesceWindow(
      { kind: 'recorded', factLog: log, recordedIds: new Set() },
      members,
      judgedQuiesceSpan(members),
      {
        inScopeOrigins: new Set(),
        signInCredit: NO_SIGN_IN_CREDIT,
        leaseWindowOf: () => ({ kind: 'hop_lease' }),
      },
    )
    // Pre-fix, B's WS reused A's id: the run log kept A's earlier fact, the window saw no foreign mutation and the
    // origin read as quiesced, so a cross-tenant readback explained by B's write could confirm.
    assert.equal(quiesceWindowReject(window, 'read'), 'foreign_mutations_in_window')
  })
})
