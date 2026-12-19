/**
 * Persona ledger id-key grammar: `classifyIdField` rides the shared `baselineIdKeyKind` grammar (`pk`, `nanoid`,
 * `*Identifier` self ids; `*Uuid` / `<stem>Id` refs), while the secret / correlation key veto stays FIRST. Entity kinds
 * come from structure (container skipping, URL collection segments, exact operation stems), never verb / wrapper lists.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  entityKindFromActionExport,
  extractDeepEntityIds,
  inferEntityKindFromPath,
  PersonaObjectLedger,
} from '../src/server/engine/persona-object-ledger.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const ID = '7c9e6679-7425-40de-944b-e07fc1f90ae7'

const one = (key: string) =>
  extractDeepEntityIds({ data: { invoices: [{ [key]: ID }] } }, { path: '/api/invoices' })

test('pk / nanoid / *Identifier are admitted as primary ids of their container', () => {
  for (const key of ['pk', 'nanoid', 'invoiceIdentifier', 'invoice_identifier', 'id', '_id']) {
    const got = one(key)
    assert.equal(got.length, 1, key)
    assert.equal(got[0]!.resourceId, ID, key)
    assert.equal(got[0]!.fieldName, key, key)
    assert.equal(got[0]!.entityKind, 'invoice', key)
  }
})

test('*Uuid / <stem>Id / <stem>_id are admitted as FK slots naming their stem', () => {
  for (const [key, kind] of [
    ['orgUuid', 'org'],
    ['org_uuid', 'org'],
    ['projectId', 'project'],
    ['project_id', 'project'],
  ] as const) {
    const got = one(key)
    assert.equal(got.length, 1, key)
    assert.equal(got[0]!.entityKind, kind, key)
  }
})

test('isSecretKey vetoes id-grammar keys before classification', () => {
  for (const key of [
    'sessionId',
    'session_id',
    'requestId',
    'traceId',
    'tokenId',
    'nonceId',
    'csrfId',
  ]) {
    assert.deepEqual(one(key), [], key)
  }
})

test('FK-shaped *Uuid entries rank ahead of primary ids and answer entity-kind queries', () => {
  const ledger = new PersonaObjectLedger()
  ledger.ingestLiveResponse({
    origin: ORIGIN,
    method: 'GET',
    path: '/api/invoices',
    status: 200,
    ownerPersona: 'alice',
    responseJson: { invoices: [{ pk: '11111111-2222-4333-8444-555555555555', orgUuid: ID }] },
  })
  const rows = ledger.query({ ownerPersona: 'alice' })
  assert.equal(rows[0]?.fieldName, 'orgUuid')
  assert.deepEqual(
    ledger.query({ entityKind: 'org' }).map(r => r.resourceId),
    [ID],
  )
})

test('structural container skipping: a Relay connection names its entity through edges / node envelopes', () => {
  const payload = { data: { invoices: { edges: [{ node: { id: 'inv_991', title: 'Q1' } }] } } }
  const got = extractDeepEntityIds(payload, { path: '/graphql' })
  assert.deepEqual(
    got.map(g => [g.entityKind, g.fieldName, g.resourceId]),
    [['invoice', 'id', 'inv_991']],
  )
})

test('structural container skipping: a relation on an identified record outranks the request path', () => {
  const payload = { id: 'po_7Qa2x', author: { id: 'us_9fK2x' } }
  const got = extractDeepEntityIds(payload, { path: '/api/posts/po_7Qa2x' })
  assert.deepEqual(
    got.map(g => [g.jsonPath, g.entityKind]),
    [
      ['$.id', 'post'],
      ['$.author.id', 'author'],
    ],
  )
  // An attribute-less envelope (`{ success, data }`) never names the entity: the request path does.
  const enveloped = extractDeepEntityIds(
    { success: true, data: { id: 'env_3kd8s' } },
    { path: '/api/projects' },
  )
  assert.deepEqual(
    enveloped.map(g => g.entityKind),
    ['project'],
  )
})

test('sessionId never enters the ledger (residual non-entity key floor)', () => {
  const ledger = new PersonaObjectLedger()
  const recorded = ledger.ingestLiveResponse({
    origin: ORIGIN,
    method: 'GET',
    path: '/api/me',
    status: 200,
    ownerPersona: 'alice',
    responseJson: { sessionId: 'sess_abc123456' },
  })
  assert.deepEqual(recorded, [])
  assert.equal(ledger.size, 0)
})

test('URL collection segment and exact operation stems name entity kinds without verb / path wordlists', () => {
  assert.equal(inferEntityKindFromPath('/client/cm9enva100001/items'), 'client')
  assert.equal(inferEntityKindFromPath('/api/v2/invoices/:id'), 'invoice')
  assert.equal(inferEntityKindFromPath('/notes/new'), 'note')
  assert.equal(inferEntityKindFromPath('/graphql'), 'resource')
  assert.equal(inferEntityKindFromPath('/api/trpc/admin.users.list'), 'user')
  assert.equal(
    inferEntityKindFromPath('/graphql', 'gql:mutation:Mutation.createInvoice'),
    'invoice',
  )
  assert.equal(inferEntityKindFromPath('/graphql', 'gql:query:listProjects'), 'project')
  assert.equal(entityKindFromActionExport('createSurveyAction'), 'survey')
})
