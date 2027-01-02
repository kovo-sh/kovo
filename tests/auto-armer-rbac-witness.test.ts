/**
 * Phase-0 captures in the live role-denial ledger (<5s, $0, no mocks: a 127.0.0.1 app, the real broker, recorder, store
 * and ledger):
 *
 *   - `backfillVetoTranscriptFromPhase0` records every whole capture into the same-origin transcript and pairs none, so
 *     a captured account's request no longer cuts the transcript of its origin;
 *   - the sibling guard of an anonymous create (`brokerSiblingGuard`) then reaches a create the run saw later;
 *   - a capture whose body was cut still cuts the transcript, and the guard sends nothing.
 */
import assert from 'node:assert/strict'
import { after, before, describe, test, type TestContext } from 'node:test'

import type { CapturedWireFrame } from '../src/server/core/ports/run-graph.ts'
import { createRoleWitnessPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import { createV9BrokerTransport } from '../src/server/engine/live-egress.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import { adoptV9RunWorldState } from '../src/server/engine/run-world-state.ts'
import { BROKER_RESPONSE_BODY_HARD_MAX_BYTES } from '../src/server/run-safety-budgets.ts'
import { backfillVetoTranscriptFromPhase0 } from '../src/server/verify/coding-prove/live-role-denial-backfill.ts'
import {
  brokerSiblingGuard,
  type MissingAuthWitnessPorts,
} from '../src/server/verify/coding-prove/prove-missing-auth-witness.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { recordBrokerExchange } from '../src/server/verify/inline/exec-verify-exchange.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { custodyStamps } from './helpers/live-denial-sequential.ts'
import { realEgressContext } from './helpers/real-egress-context.ts'
import { realGrant } from './helpers/real-grant.ts'
import { withEnv } from './helpers/with-env.ts'
import { sentHeadersOf } from '../src/server/boundary/transport/broker-outbound-request-plane.ts'
import { answering } from './helpers/result-arms.ts'

const ORIGIN = 'http://app.local'
const JSON_HDR = { 'content-type': 'application/json' }

let n = 0
const frame = (persona: string, over: Partial<CapturedWireFrame> = {}): CapturedWireFrame => ({
  captureId: `cap_${(n += 1)}`,
  persona,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/api/reports/9',
  pathTemplate: '/api/reports/:id',
  pathTruncated: false,
  requestHeaders: { accept: 'application/json' },
  csrfHeaderName: null,
  rawRequestBody: null,
  requestBodyTruncated: false,
  status: persona === 'admin' ? 200 : 403,
  responseHeaders: JSON_HDR,
  responseMediaType: 'application/json',
  rawResponseBody: persona === 'admin' ? '{"id":9,"title":"q3"}' : '{"error":"forbidden"}',
  responseBodyTruncated: false,
  hostExchangeId: `bx_${n}`,
  transport: 'rest',
  operationKey: 'GET /api/reports/:id',
  isMutation: false,
  entityIds: ['9'],
  capturedAtMs: n,
  ...over,
})

function runBackfill(
  frames: readonly CapturedWireFrame[],
  ledger: LiveRoleDenialLedger = new LiveRoleDenialLedger({}),
) {
  const events: { kind: string; outcome: unknown }[] = []
  backfillVetoTranscriptFromPhase0({
    ledger,
    frames,
    emit: (kind, outcome) => events.push({ kind, outcome }),
  })
  return { ledger, events }
}

describe('Phase-0 transcript backfill', () => {
  test('an owner 2xx and a member 403 on one request join the transcript and never pair', () => {
    const frames = [frame('admin'), frame('member')]
    const { ledger, events } = runBackfill(frames)
    assert.deepEqual(events, [
      {
        kind: 'rbac.live_denial_ledger.phase0_backfilled',
        outcome: {
          vetoOnly: 2,
          dropped: { truncated: 0, no_host_exchange: 0 },
          originsTruncated: 0,
        },
      },
    ])
    const transcript = ledger.sameOriginExchanges(ORIGIN)
    assert.ok(transcript.kind === 'complete')
    const ids = frames.map(f => f.hostExchangeId)
    assert.deepEqual(
      [transcript.exchanges.map(e => e.exchangeId), [...transcript.backfilled]],
      [ids, ids],
    )
    assert.equal(ledger.pairsRecorded, 0)
    assert.equal(ledger.witnesses().length, 0)
  })

  test('a live denial never pairs with a Phase-0 read, which the transcript lists first', () => {
    const ledger = new LiveRoleDenialLedger({})
    const member = frame('member')
    ledger.recordExchange({
      exchangeId: 'live_1',
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: member.pathAndQuery,
      status: 403,
      credKey: 'member',
      tenant: 'acme',
      dispatchedAfter: 0,
      requestHeaders: sentHeadersOf(member.requestHeaders),
      responseHeaders: JSON_HDR,
      responseBody: member.rawResponseBody,
      ...custodyStamps({ factLogSeq: 1, sessionGeneration: 'g1' }),
    })
    const owner = frame('admin')
    runBackfill([owner], ledger)
    assert.equal(ledger.pairsRecorded, 0)
    const transcript = ledger.sameOriginExchanges(ORIGIN)
    assert.ok(transcript.kind === 'complete')
    assert.deepEqual(
      transcript.exchanges.map(e => e.exchangeId),
      [owner.hostExchangeId, 'live_1'],
    )
  })

  test('a cut path or body, or a missing host exchange id, cuts its own origin only', () => {
    const cuts: readonly (readonly [
      Partial<CapturedWireFrame>,
      'truncated' | 'no_host_exchange',
    ])[] = [
      [{ pathTruncated: true }, 'truncated'],
      [{ requestBodyTruncated: true }, 'truncated'],
      [{ responseBodyTruncated: true }, 'truncated'],
      [{ hostExchangeId: null }, 'no_host_exchange'],
    ]
    const other = 'http://other.local'
    for (const persona of ['anon', 'member'])
      for (const [over, reason] of cuts) {
        const { ledger, events } = runBackfill([
          frame(persona, over),
          frame(persona, { origin: other }),
        ])
        const dropped = { truncated: 0, no_host_exchange: 0, [reason]: 1 }
        assert.deepEqual(
          events.map(e => e.outcome),
          [{ vetoOnly: 1, dropped, originsTruncated: 1 }],
        )
        assert.equal(ledger.sameOriginExchanges(ORIGIN).kind, 'truncated')
        assert.equal(ledger.sameOriginExchanges(other).kind, 'complete')
      }
  })
})

// ---- the whole path: a recorded Phase-0 request of an account, then the sibling guard of a live round ----

const TENANT = 'tenant-a'
const TOKEN = 'token-of-the-owner-0123456789'
const LONG = JSON.stringify([{ pad: 'p'.repeat(BROKER_RESPONSE_BODY_HARD_MAX_BYTES) }])

/** Anyone may create a notice; only the signed-in owner may create a user. */
async function phase0Then(t: TestContext, phase0Path: '/api/me' | '/api/export') {
  const { origin } = await listenDisposable(t, (req, res) => {
    const isOwner = req.headers.authorization === `Bearer ${TOKEN}`
    const status = req.method === 'GET' ? 200 : req.url === '/api/ops/users' && !isOwner ? 401 : 201
    res.writeHead(status, JSON_HDR)
    if (req.url === '/api/export') res.end(LONG)
    else res.end(status === 401 ? '{"error":"unauthorized"}' : '{"id":7}')
  })
  const real = realGrant(t, {
    origins: [origin],
    maxRpsPerOrigin: 300,
    personas: [{ handle: 'owner', tenantRef: TENANT, authKind: 'bearer', secret: TOKEN }],
  })
  const { run, assignmentId, broker, grant, secrets, graph } = real
  const { store } = real.stored
  const captured = await broker.executeHttp(
    {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      ...{ origin, method: 'GET', pathAndQuery: phase0Path, runId: run.id, personaHandle: 'owner' },
    },
    grant,
    AbortSignal.timeout(10_000),
  )
  const { id } = recordBrokerExchange(store, run, assignmentId, captured, secrets)
  const stored = store.getExchange(run.id, id)
  assert.equal(stored.personaHandle, 'owner')
  assert.equal(stored.authGeneration, null, 'no recorder attests an auth generation')
  adoptV9RunWorldState({ runId: run.id, storage: store, approvedOrigins: [origin], secrets })

  const egress = realEgressContext(real)
  const { ledger } = egress.liveRoleDenial
  const { events } = runBackfill(graph.capturedWireVault.listReplayable(), ledger)
  const afterBackfill = ledger.sameOriginExchanges(origin).kind
  const pairsRecorded = ledger.pairsRecorded

  const transport = answering(createV9BrokerTransport(egress))
  const create = async (persona: string, path: string): Promise<RecordedProveExchange> => {
    const res = await transport({
      round: { kind: 'no_round', reason: 'test' },
      hopCustody: 'isolated_prove',
      ...{ origin, method: 'POST', path, headers: JSON_HDR, body: '{"name":"n"}' },
      ...(persona === 'anonymous' ? {} : { principalId: persona }),
    })
    const isOwner = persona === 'owner'
    return {
      ...{ exchangeId: res.exchangeId, seq: 1, origin, method: 'POST', path, pathAndQuery: path },
      ...{ query: {}, rawRequestUrl: path, rawRequestHeaders: {}, rawRequestBody: undefined },
      ...{ requestHeaders: {}, requestBody: undefined, requestJson: undefined },
      ...{ status: res.status, responseHeaders: {}, responseBody: '', responseJson: undefined },
      ...{ actorPersona: persona, actorTenant: isOwner ? TENANT : null, actorRole: null },
      ...{ credentialFingerprint: null, usedHandles: [] },
    }
  }
  // The round comes after Phase 0: the owner creates a user, then the anonymous probe creates a notice.
  assert.equal((await create('owner', '/api/ops/users')).status, 201)
  const probe = await create('anonymous', '/api/ops/notices')
  assert.equal(probe.status, 201)
  const replayed: string[] = []
  const counted: string[] = []
  const ports: MissingAuthWitnessPorts = {
    replayAs: async (persona, source) => {
      replayed.push(`${persona} ${source.method} ${source.pathAndQuery}`)
      return { kind: 'sent', exchange: await create(persona, source.pathAndQuery) }
    },
    peerReplay: {
      personaMap: new Map([
        [
          'owner',
          { id: 'owner', tenant: TENANT, role: 'owner', authenticated: true, routingHeaders: {} },
        ],
      ]),
      replayAsPersona: () => Promise.reject(new Error('the sibling guard asks no peer')),
    },
    roleWitnesses: createRoleWitnessPort(ledger),
    onCounter: name => void counted.push(name),
  }
  const miss = await brokerSiblingGuard(ports, probe)
  return { events, afterBackfill, pairsRecorded, miss, replayed, counted }
}

describe('a recorded Phase-0 request of an account, then the sibling guard', () => {
  let env: Disposable
  before(() => {
    env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  })
  after(() => env[Symbol.dispose]())

  test('whole: the transcript stays complete and the guard replays the later sibling create', async t => {
    const seen = await phase0Then(t, '/api/me')
    assert.equal(seen.events.length, 1)
    assert.equal(seen.afterBackfill, 'complete')
    assert.equal(seen.pairsRecorded, 0)
    assert.equal(seen.miss, null)
    assert.deepEqual(seen.replayed, ['anonymous POST /api/ops/users', 'owner POST /api/ops/users'])
    assert.equal(seen.counted.length, 1)
  })

  test('cut: a body the broker could not keep whole cuts the transcript and nothing is replayed', async t => {
    const seen = await phase0Then(t, '/api/export')
    assert.equal(seen.afterBackfill, 'truncated')
    assert.equal(seen.pairsRecorded, 0)
    assert.equal(seen.miss, 'run_transcript_truncated')
    assert.deepEqual([seen.replayed, seen.counted], [[], []])
  })
})
