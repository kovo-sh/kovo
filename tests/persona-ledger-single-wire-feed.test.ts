/**
 * `PersonaObjectLedger` single wire feed: the ledger ingests each Plane-1 `CapturedWireFrame` through the status-gated
 * `ingestCapturedFrame` path only (never a second pass over the Plane-2 exemplar projection of the same frame), so a
 * non-2xx response that echoes another tenant's entity id never mints a ledger entry owned by the denied persona.
 * It also covers captured-frame ingestion of tenant headers, JSON entities and Next.js Flight frames, and the tenant-header
 * attribution that never credits a swapped victim value to the attacker persona.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import test from 'node:test'
import { CapturedWireVault } from '../src/server/engine/captured-wire-vault.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import type { GridPrincipal } from '../src/server/engine/proxy-grid.ts'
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
    bodyArtifactId: `blob-${id}`,
    bodySha256: createHash('sha256').update(JSON.stringify(body)).digest('hex'),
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
  const blobs = new Map(rows.map(r => [r.bodyArtifactId, r.bodyPreview]))
  const storage: WorldStateStore = {
    searchExchanges: () => [...rows].reverse(),
    readBlob: (blobId: string) => blobs.get(blobId) ?? '',
  } as never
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

const PRINCIPALS: readonly GridPrincipal[] = [
  {
    id: 'org_a_owner',
    tenantId: 'org-a',
    role: 'owner',
    privilegeTier: 'high',
    authState: 'active',
    multiTenant: false,
  },
  {
    id: 'org_a_member',
    tenantId: 'org-a',
    role: 'member',
    privilegeTier: 'low',
    authState: 'active',
    multiTenant: false,
  },
  {
    id: 'org_b_owner',
    tenantId: 'org-b',
    role: 'owner',
    privilegeTier: 'high',
    authState: 'active',
    multiTenant: false,
  },
  {
    id: 'anon',
    tenantId: 'public',
    role: 'anon',
    privilegeTier: 'anon',
    authState: 'unverified',
    multiTenant: false,
  },
]

test('PersonaObjectLedger.ingestCapturedFrame ingests tenant headers, JSON entities, and Next.js Flight frames', () => {
  const ledger = new PersonaObjectLedger()
  ledger.registerPrincipals(PRINCIPALS)
  const vault = new CapturedWireVault()
  const jsonFrame = vault.record({
    origin: 'https://app.test',
    method: 'GET',
    path: '/api/projects',
    requestHeaders: { accept: 'application/json', 'x-tenant-id': 'org-a' },
    responseStatus: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify({ projects: [{ id: 'proj-alpha-77', name: 'Core' }] }),
    personaLabel: 'org_a_owner',
  })
  const flightFrame = vault.record({
    origin: 'https://app.test',
    method: 'POST',
    path: '/dashboard',
    requestHeaders: { 'next-action': 'a'.repeat(40), accept: 'text/x-component' },
    requestBody: '["proj-alpha-77"]',
    responseStatus: 200,
    responseHeaders: { 'content-type': 'text/x-component' },
    responseBody: '0:{"ok":true,"invoice":{"id":"inv-flight-881"}}\n',
    personaLabel: 'org_a_owner',
  })
  assert.ok(jsonFrame && flightFrame)
  assert.ok(ledger.ingestCapturedFrame(jsonFrame).entitiesAdded >= 1)
  assert.ok(ledger.ingestCapturedFrame(flightFrame).entitiesAdded >= 1)
  assert.ok(
    ledger
      .listTenantHeaders('org_a_owner')
      .some(h => h.headerName === 'x-tenant-id' && h.value === 'org-a'),
  )
  const ids = new Set(ledger.list().map(e => e.resourceId))
  assert.ok(ids.has('proj-alpha-77'))
  assert.ok(ids.has('inv-flight-881'))
})

test('tenant-header ledger: a swapped victim value recorded under the attacker persona is never attributed to it', () => {
  const ledger = new PersonaObjectLedger()
  ledger.registerPrincipals(PRINCIPALS.filter(p => p.id !== 'anon'))
  const frame = (persona: string, team: string) =>
    ({
      persona,
      origin: 'http://127.0.0.1:1',
      method: 'GET',
      pathAndQuery: '/api/x',
      status: 403,
      requestHeaders: { 'x-team-id': team },
    }) as unknown as Parameters<PersonaObjectLedger['ingestCapturedFrame']>[0]
  ledger.ingestCapturedFrame(frame('org_a_owner', 'team-a1'))
  ledger.ingestCapturedFrame(frame('org_b_owner', 'team-b1'))
  ledger.ingestCapturedFrame(frame('org_b_owner', 'team-a1')) // cross-tenant swap probe
  ledger.ingestCapturedFrame(frame('org_a_owner', 'team-b1')) // reverse swap probe
  ledger.ingestCapturedFrame(frame('org_a_member', 'team-a1')) // same tenant: legitimately shared
  const of = (p: string) => ledger.listTenantHeaders(p).map(h => h.value)
  assert.deepEqual(of('org_a_owner'), ['team-a1'])
  assert.deepEqual(of('org_b_owner'), ['team-b1'])
  assert.deepEqual(of('org_a_member'), ['team-a1'])
})
