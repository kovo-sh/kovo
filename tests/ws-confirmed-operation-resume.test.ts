/**
 * A confirmed WebSocket finding is one operation, live and after a resume (no network, no LLM). Real run session, sink,
 * ledger and store: the operations a resume reads back equal the live ledger's, and a board lead on the socket's `GET`
 * handshake or a wire lead on its recorded `WS` verb is already proved under both. Twins: another path or contract stays
 * open, a plain HTTP finding keeps its key, and a `GET` finding never hides a conversation.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { canonicalLeadOperationKey } from '../src/server/core/url/lead-operation-key.ts'
import { bindHostReceiptPersistence } from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { priorConfirmedOperationsOf } from '../src/server/orchestration/run-session-leads.ts'
import { createLlmTurnSource } from '../src/server/orchestration/run-session-turn-sources.ts'
import { openRunSession } from '../src/server/orchestration/run-session.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'
import { committedOperationsOf } from '../src/server/verify/leads/committed-confirmations.ts'
import { confirmationCovers } from '../src/server/verify/leads/explore-lead-admission.ts'
import type { LedgerOperation } from '../src/server/verify/leads/lead-admission.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import { leadWitnessesOf } from './helpers/lead-witness.ts'
import { ORIGIN } from './helpers/review-lead-premise-fixture.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { stubWorkerBackend } from './helpers/worker-backend-stub.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

/** Confirm one `bola` finding on `method pathAndQuery`; the live ledger's operations and the ones a resume reads back. */
async function confirmOn(t: TestContext, method: string, pathAndQuery: string, sent = '') {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-ws-resume-'))
  const storage = new Store(dir)
  const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const open: { session?: ReturnType<typeof openRunSession> } = {}
  const broker = new RequestBroker({ transport: async () => assert.fail('no network') })
  t.after(async () => {
    await open.session?.dispose()
    await broker.closeTransport()
    disposeRunScope(runId)
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  storage.updateRun(runId, { status: 'running', phase: 'investigation' })
  const graph = composeRun(
    {
      storage,
      broker,
      backend: stubWorkerBackend(),
      personaAuth: new PersonaAuthManager(),
      canaryBroker: new CanaryBroker({ storage }),
      profiles: [],
      signal: new AbortController().signal,
      maxDurationMs: 60_000,
      permitted: () => true,
    },
    storage.run(runId),
  )
  const session = openRunSession(graph, storage.run(runId), createLlmTurnSource())
  open.session = session
  const factLog = new HostFactLog({ runId })
  factLog.recordExchange({
    exchangeId: 'ex_probe',
    origin: ORIGIN,
    method,
    pathAndQuery,
    status: method === 'WS' ? 101 : 200,
    actor: 'bob',
    actorPrivilege: 'member',
    actorTenant: 'tenant-b',
    rawRequestBody: sent,
  })
  // The kernel round that confirmed it, sealed as a live prove seals one: it lends the receipt its protocol opId.
  const [path = '', query] = pathAndQuery.split('?')
  const probe = {
    ...{ exchangeId: 'ex_probe', seq: 1, origin: ORIGIN, method, path, status: 200 },
    ...{ actorPersona: 'bob', actorTenant: 'tenant-b', actorRole: 'member', isAnonymous: false },
    ...(query === undefined ? {} : { query }),
    ...(sent === '' ? {} : { requestBody: sent }),
  }
  const capsule = {
    ...{ schemaVersion: 1, oracle: 'tenancy_canary', opId: null, outcome: 'confirmed' },
    ...{ reasonCode: null, failedStage: null, facts: [probe], personas: [], canaries: [] },
    claims: { probe: 'ex_probe', anonControls: [], controls: [], transcript: null },
    policyPremise: null,
    verdict: { confirmed: true, reasonCode: null, rejectedBy: null, reason: 'confirmed' },
  }
  storage.insertKernelInputSnapshot({
    ...{ runId, oracle: 'tenancy_canary', opId: null, outcome: 'confirmed', reasonCode: null },
    ...{ snapshotJson: JSON.stringify(capsule), exchanges: [] },
  })
  const persist = bindHostReceiptPersistence({ sink: session.findingSink, factLog, secrets: [] })
  const ref = persist({
    oracle: 'cross_tenant_read',
    vulnClass: 'bola',
    confirmed: true,
    reasonCode: 'kernel_confirmed',
    exchangeIds: ['ex_probe'],
    oobEventIds: [],
    target: { kind: 'probe_exchange', exchangeId: 'ex_probe' },
    settlement: 'two_round',
  })
  assert.ok(ref)
  return {
    live: session.confirmedOperations.operations(),
    resumed: priorConfirmedOperationsOf(storage, runId),
  }
}

/** What the review decides on a board lead naming `route`. */
const boardDecision = (proved: readonly LedgerOperation[], route: string, oracle = 'bola') =>
  selectUnifiedReviewCandidates(
    {
      leads: [],
      witnessesOf: () => leadWitnessesOf([]),
      observedDenialsOf: () => [],
      authority: NO_RUN_AUTHORITY,
      effects: WIRE_ONLY,
      secrets: [],
      source: {
        ...NO_SOURCE_FACTS,
        approvedOrigins: [ORIGIN],
        boardLeads: [
          { id: 'post', area: 'src', route, origin: null, routePath: null, oracle, text: 'claim' },
        ],
        proved,
      },
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  ).map(e => (e.kind === 'excluded' ? e.reason : 'review'))

const coversWire = (proved: readonly LedgerOperation[], operationKey: string): boolean =>
  proved.some(c => confirmationCovers(c, { origin: c.origin, operationKey }, 'bola'))

test('a confirmed WebSocket operation reads back as the live ledger holds it', async t => {
  const { live, resumed } = await confirmOn(t, 'WS', '/ws/rooms/7?title=x')
  assert.equal(live.length, 1)
  assert.deepEqual(resumed, live)
  assert.deepEqual(
    live.map(o => o.operationKey),
    ['WS /ws/rooms/:id#msg:handshake'],
  )
  for (const proved of [live, resumed]) {
    assert.deepEqual(boardDecision(proved, 'GET /ws/rooms/{id}'), ['already_proved'])
    assert.ok(coversWire(proved, 'WS /ws/rooms/:id#msg:handshake'))
    assert.ok(!coversWire(proved, 'WS /ws/rooms/:id#msg:rename'))
    // Another path, method or contract is still argued.
    assert.deepEqual(boardDecision(proved, 'GET /ws/lobbies/{id}'), ['review'])
    assert.deepEqual(boardDecision(proved, 'POST /ws/rooms/{id}'), ['review'])
    assert.deepEqual(boardDecision(proved, 'GET /ws/rooms/{id}', 'query_differential'), ['review'])
  }
})

test('one message type proved on a socket leaves the endpoint and its other messages open', async t => {
  const { live, resumed } = await confirmOn(t, 'WS', '/ws', '{"type":"rename","id":7}')
  assert.equal(live.length, 1)
  assert.deepEqual(resumed, live)
  assert.deepEqual(boardDecision(resumed, 'GET /ws#msg:rename'), ['already_proved'])
  assert.deepEqual(boardDecision(resumed, 'GET /ws#msg:delete'), ['review'])
  assert.deepEqual(boardDecision(resumed, 'GET /ws'), ['review'])
})

test('a plain HTTP finding keeps its key, and a GET finding never hides a conversation', async t => {
  const { live, resumed } = await confirmOn(t, 'GET', '/ws/rooms/7')
  assert.deepEqual(resumed, live)
  assert.deepEqual(
    resumed.map(o => o.operationKey),
    ['GET /ws/rooms/:id'],
  )
  assert.deepEqual(boardDecision(resumed, 'GET /ws/rooms/{id}'), ['already_proved'])
  assert.ok(!coversWire(resumed, 'WS /ws/rooms/:id#msg:handshake'))
})

test('a Socket.IO call confirmed over a socket keeps its opId on read-back', () => {
  const opId = 'ns:/|event:rename'
  const operationKey = canonicalLeadOperationKey('WS', '/socket.io/', opId)
  const origin = ORIGIN.toLowerCase()
  const probe = { exchangeId: 'ex_probe', origin, operationKey }
  const receipt = {
    vulnClass: 'bola',
    target: { origin: ORIGIN, method: 'WS', pathAndQuery: '/socket.io/' },
    exchangeIds: ['ex_probe'],
  } as Parameters<typeof committedOperationsOf>[0]
  const [proved, ...others] = committedOperationsOf(receipt, [probe])
  assert.deepEqual([proved, others], [{ origin, operationKey, vulnClass: 'bola' }, []])
  const handshake = canonicalLeadOperationKey('GET', '/socket.io/', opId)
  assert.ok(confirmationCovers(proved!, { origin, operationKey: handshake }, 'bola'))
  const other = canonicalLeadOperationKey('GET', '/socket.io/', 'ns:/|event:leave')
  assert.ok(!confirmationCovers(proved!, { origin, operationKey: other }, 'bola'))
})
