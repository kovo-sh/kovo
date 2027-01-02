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
import {
  canonicalLeadOperationKey,
  splitLeadOperationKey,
} from '../src/server/core/url/lead-operation-key.ts'
import { bindHostReceiptPersistence } from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { priorConfirmedOperationsOf } from '../src/server/orchestration/run-session-leads.ts'
import { createLlmTurnSource } from '../src/server/orchestration/run-session-turn-sources.ts'
import { openRunSession } from '../src/server/orchestration/run-session.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'
import { committedOperationsOf } from '../src/server/verify/leads/committed-confirmations.ts'
import { confirmationCovers } from '../src/server/verify/leads/confirmed-operation.ts'
import type { LedgerOperation } from '../src/server/verify/leads/lead-admission.ts'
import { ORIGIN } from './helpers/review-lead-premise-fixture.ts'
import { stubWorkerBackend } from './helpers/worker-backend-stub.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { placeRun } from './helpers/place-run.ts'
import { sourceDirOf } from './helpers/source-repo.ts'
import { sealedClaim } from './helpers/sealed-claim.ts'

/**
 * Confirm one `bola` finding on `method pathAndQuery`; the live ledger's operations and the ones a resume reads back.
 * `boardRoutes`: each has a stored `GET` lead before the confirm; `openRoutes` are those still open after it.
 */
async function confirmOn(
  t: TestContext,
  method: string,
  pathAndQuery: string,
  sent = '',
  boardRoutes: readonly string[] = [],
) {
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
  placeRun(storage, runId, { status: 'running', phase: 'investigation' })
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
  const session = openRunSession(
    graph,
    storage.run(runId),
    createLlmTurnSource(),
    sourceDirOf(storage, runId),
  )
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
  for (const pathTemplate of boardRoutes)
    storage.upsertVerificationLead({
      ...{ runId, origin: ORIGIN, method: 'GET', pathTemplate, vulnClass: 'bola', oracle: 'bola' },
      operationKey: canonicalLeadOperationKey('GET', pathTemplate),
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
    openRoutes: storage.listVerificationLeadsForRun(runId).map(l => l.pathTemplate),
  }
}

/** Whether what the run proved settles a lead naming `route`. */
const settles = (proved: readonly LedgerOperation[], route: string, oracle = 'bola'): boolean => {
  const { method, path } = splitLeadOperationKey(route)
  const operationKey = canonicalLeadOperationKey(method, path)
  return proved.some(c =>
    confirmationCovers(c, { origin: c.origin, operationKey }, sealedClaim(oracle)),
  )
}

const coversWire = (proved: readonly LedgerOperation[], operationKey: string): boolean =>
  proved.some(c => confirmationCovers(c, { origin: c.origin, operationKey }, sealedClaim('bola')))

test('a confirmed WebSocket operation reads back as the live ledger holds it', async t => {
  const { live, resumed } = await confirmOn(t, 'WS', '/ws/rooms/7?title=x')
  assert.equal(live.length, 1)
  assert.deepEqual(resumed, live)
  assert.deepEqual(
    live.map(o => o.operationKey),
    ['WS /ws/rooms/:id#msg:handshake'],
  )
  for (const proved of [live, resumed]) {
    assert.ok(settles(proved, 'GET /ws/rooms/{id}'))
    assert.ok(coversWire(proved, 'WS /ws/rooms/:id#msg:handshake'))
    assert.ok(!coversWire(proved, 'WS /ws/rooms/:id#msg:rename'))
    // Another path, method or contract stays open.
    assert.ok(!settles(proved, 'GET /ws/lobbies/{id}'))
    assert.ok(!settles(proved, 'POST /ws/rooms/{id}'))
    assert.ok(!settles(proved, 'GET /ws/rooms/{id}', 'query_differential'))
  }
})

test('one message type proved on a socket leaves the endpoint and its other messages open', async t => {
  const { live, resumed } = await confirmOn(t, 'WS', '/ws', '{"type":"rename","id":7}')
  assert.equal(live.length, 1)
  assert.deepEqual(resumed, live)
  assert.ok(settles(resumed, 'GET /ws#msg:rename'))
  assert.ok(!settles(resumed, 'GET /ws#msg:delete'))
  assert.ok(!settles(resumed, 'GET /ws'))
})

test('a stored lead on the handshake of a confirmed conversation is replaced, and no other', async t => {
  const routes = ['/ws/rooms/{id}', '/ws/lobbies/{id}']
  const { live, resumed, openRoutes } = await confirmOn(t, 'WS', '/ws/rooms/7', '', routes)
  assert.deepEqual(openRoutes, ['/ws/lobbies/{id}'])
  for (const proved of [live, resumed])
    assert.deepEqual(
      routes.map(route => settles(proved, `GET ${route}`)),
      [true, false],
    )
  const sent = '{"type":"rename","id":7}'
  const renamed = await confirmOn(t, 'WS', '/ws', sent, ['/ws', '/ws#msg:rename'])
  assert.deepEqual(renamed.openRoutes, ['/ws'], 'one message proves nothing of the bare endpoint')
  assert.ok(!settles(renamed.resumed, 'GET /ws'))
})

test('a plain HTTP finding keeps its key, and a GET finding never hides a conversation', async t => {
  const { live, resumed } = await confirmOn(t, 'GET', '/ws/rooms/7')
  assert.deepEqual(resumed, live)
  assert.deepEqual(
    resumed.map(o => o.operationKey),
    ['GET /ws/rooms/:id'],
  )
  assert.ok(settles(resumed, 'GET /ws/rooms/{id}'))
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
  assert.ok(confirmationCovers(proved!, { origin, operationKey: handshake }, sealedClaim('bola')))
  const other = canonicalLeadOperationKey('GET', '/socket.io/', 'ns:/|event:leave')
  assert.ok(!confirmationCovers(proved!, { origin, operationKey: other }, sealedClaim('bola')))
})
