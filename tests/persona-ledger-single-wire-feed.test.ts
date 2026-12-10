/**
 * `PersonaObjectLedger` single wire feed: the ledger ingests each Plane-1 `CapturedWireFrame` through the status-gated
 * `ingestCapturedFrame` path only (never a second pass over the Plane-2 exemplar projection of the same frame), so a
 * non-2xx response that echoes another tenant's entity id never mints a ledger entry owned by the denied persona.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import {
  adoptV9RunWorldState,
  releaseV9RunWorldState,
  type WorldStateStore,
} from '../src/server/engine/run-world-state.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const JSON_HEADERS = { 'content-type': 'application/json' }
const OWN_ENTITY = '0b9f2c6e-4d1a-4c3b-9e7f-1a2b3c4d5e01'
const FOREIGN_DENIED = '7c1d8e2f-3a4b-4c5d-8e9f-0a1b2c3d4e02'
const FOREIGN_MISSING = '9e2f1a3b-5c6d-4e7f-8a9b-0c1d2e3f4a03'
const FOREIGN_LIVE_DENIED = '2a3b4c5d-6e7f-4a8b-9c0d-1e2f3a4b5c04'

function storedRow(id: string, status: number, path: string, body: unknown, createdAt: number) {
  return {
    id,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: path,
    status,
    mediaType: 'application/json',
    reqHeaders: { accept: 'application/json' },
    respHeaders: JSON_HEADERS,
    bodyPreview: JSON.stringify(body),
    personaHandle: 'org_b_owner',
    createdAt,
  }
}

test('session ledger feed: non-2xx frames never mint entities and each frame is ingested once', () => {
  const runId = 'run-persona-ledger-single-feed'
  const rows = [
    storedRow('ex-1', 200, `/api/items/${OWN_ENTITY}`, { id: OWN_ENTITY, name: 'own' }, 1),
    storedRow('ex-2', 403, `/api/items/${FOREIGN_DENIED}`, { error: { id: FOREIGN_DENIED } }, 2),
    storedRow(
      'ex-3',
      404,
      `/api/items/${FOREIGN_MISSING}`,
      { id: FOREIGN_MISSING, found: false },
      3,
    ),
  ]
  const storage: WorldStateStore = { searchExchanges: () => [...rows].reverse() } as never
  const catalog = adoptV9RunWorldState({ runId, storage, approvedOrigins: [ORIGIN], secrets: [] })
  try {
    // Session wiring (run-session): replay retained frames, then subscribe to live vault captures.
    const ledger = new PersonaObjectLedger()
    for (const frame of catalog.vault.listReplayable()) ledger.ingestCapturedFrame(frame)
    let liveAdded = 0
    const unsubscribe = catalog.vault.onRecord(frame => {
      liveAdded += ledger.ingestCapturedFrame(frame).entitiesAdded
    })
    catalog.record({
      origin: ORIGIN,
      method: 'GET',
      path: `/api/items/${FOREIGN_LIVE_DENIED}`,
      requestHeaders: { accept: 'application/json' },
      responseStatus: 403,
      responseHeaders: JSON_HEADERS,
      responseBody: JSON.stringify({ id: FOREIGN_LIVE_DENIED, denied: true }),
      personaLabel: 'org_b_owner',
    })
    unsubscribe()

    const ids = new Set(ledger.list().map(e => e.resourceId))
    assert.ok(ids.has(OWN_ENTITY), '2xx response ids are ingested')
    for (const foreign of [FOREIGN_DENIED, FOREIGN_MISSING, FOREIGN_LIVE_DENIED])
      assert.equal(ids.has(foreign), false, `non-2xx echoed id ${foreign} must not be minted`)
    assert.equal(liveAdded, 0, 'a live 403 frame adds no ledger entity')

    // The ledger exposes exactly one wire ingest primitive (no exemplar-projection second pass).
    assert.equal('hydrateFromWireExemplars' in ledger, false)
    const ownFrame = catalog.vault.listReplayable().find(f => f.entityIds.includes(OWN_ENTITY))
    assert.ok(ownFrame)
    const before = ledger.size
    assert.equal(
      ledger.ingestCapturedFrame(ownFrame).entitiesAdded,
      0,
      're-ingesting a frame is idempotent',
    )
    assert.equal(ledger.size, before)
  } finally {
    releaseV9RunWorldState(runId, catalog)
  }
})
