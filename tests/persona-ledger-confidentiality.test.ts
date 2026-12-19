/**
 * Persona ledger confidentiality: session / nonce / request-correlation identifiers and credential material are never
 * entity ids. `sessionId` / `nonceId` (absent from the vault's secret-field grammar) stay excluded by the ledger's own
 * non-entity key set, across `extractDeepEntityIds`, live response ingest, and tenant-context header custody.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  extractDeepEntityIds,
  PersonaObjectLedger,
  tenantContextHeaderValue,
} from '../src/server/engine/persona-object-ledger.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const SESSION = '0f8fad5b-d9cb-469f-a165-70867728950e'
const NONCE = '6ba7b810-9dad-41d1-80b4-00c04fd430c8'
const PROJECT = '7c9e6679-7425-40de-944b-e07fc1f90ae7'

const NON_ENTITY_KEYS: readonly string[] = [
  'sessionId',
  'session_id',
  'nonceId',
  'nonce_id',
  'requestId',
  'traceId',
  'correlationId',
  'spanId',
  'tokenId',
  'csrfId',
  'xsrfId',
  'clientSecret',
  'webhookSecret',
  'signingSecret',
]

test('sessionId / nonceId and correlation ids are never harvested as entity ids', () => {
  for (const key of NON_ENTITY_KEYS) {
    assert.deepEqual(
      extractDeepEntityIds({ data: { [key]: SESSION } }, { path: '/api/projects' }),
      [],
      key,
    )
  }
  const mixed = extractDeepEntityIds(
    { data: { sessionId: SESSION, nonceId: NONCE, project: { id: PROJECT } } },
    { path: '/api/projects' },
  )
  assert.deepEqual(
    mixed.map(e => e.resourceId),
    [PROJECT],
  )
})

test('live 2xx ingest records the entity but never the session or nonce value', () => {
  const ledger = new PersonaObjectLedger()
  const recorded = ledger.ingestLiveResponse({
    origin: ORIGIN,
    method: 'POST',
    path: '/api/projects',
    status: 201,
    ownerPersona: 'org-a:owner',
    responseJson: { sessionId: SESSION, nonce_id: NONCE, project: { id: PROJECT } },
  })
  assert.deepEqual(
    recorded.map(e => e.resourceId),
    [PROJECT],
  )
  assert.equal(recorded[0]!.mintSource, 'live_create')
  const ids = ledger.list().map(e => e.resourceId)
  assert.ok(!ids.includes(SESSION) && !ids.includes(NONCE))
})

test('registered secret values are refused even under an entity-shaped key', () => {
  const ledger = new PersonaObjectLedger()
  const recorded = ledger.ingestLiveResponse({
    origin: ORIGIN,
    method: 'GET',
    path: '/api/projects',
    status: 200,
    ownerPersona: 'org-a:owner',
    responseJson: { project: { id: PROJECT } },
    secrets: [{ placeholder: '[persona:cookie]', value: PROJECT }],
  })
  assert.deepEqual(recorded, [])
})

test('session and credential headers never become tenant-context headers', () => {
  assert.equal(tenantContextHeaderValue('x-session-id', SESSION), null)
  assert.equal(tenantContextHeaderValue('authorization', PROJECT), null)
})

test('query ranks declared roles by the canonical persona rank', () => {
  const ledger = new PersonaObjectLedger()
  for (const [persona, id] of [
    ['org-a:viewer', 'a1'],
    ['org-a:owner', 'a2'],
    ['org-a:admin', 'a3'],
  ] as const) {
    ledger.ingestLiveResponse({
      origin: ORIGIN,
      method: 'GET',
      path: '/api/projects',
      status: 200,
      ownerPersona: persona,
      responseJson: { project: { id: `${PROJECT.slice(0, -2)}${id}` } },
    })
  }
  assert.deepEqual(
    ledger.query({ entityKind: 'project' }).map(e => e.role),
    ['owner', 'admin', 'viewer'],
  )
})
