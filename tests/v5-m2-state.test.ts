import assert from 'node:assert/strict'
import { test } from 'node:test'
import { isOpaqueResourceId } from '../src/server/store.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const origin = 'https://app.example.test'

test('isOpaqueResourceId recognizes every modern opaque-ID shape', () => {
  for (const id of [
    '7',
    '507f1f77bcf86cd799439011',
    '01ARZ3NDEKTSV4RRFFQ69G5FAV',
    'V1StGXR8_Z5jdHi6B-myT',
    'k9J2mQ',
    '4f8f6e7a-6f0b-4d2f-8a5a-7c4b1b2c3d4e',
  ]) assert.ok(isOpaqueResourceId(id), `Expected ${id} to classify as an opaque id`)
})

test('credential-shaped values are never persisted raw', async t => {
  const { storage } = makeStore(t)
  const { runId } = await setupApprovedRun(storage)
  const sample = storage.recordResourceSample({
    runId,
    ownerPersona: 'user_a',
    resourceKey: 'apiKeyId',
    resourceId: 'sk-or-v1-0123456789abcdef0123456789abcdef',
    origin,
    endpoint: '/api/me',
    method: 'GET',
  })
  assert.equal(sample?.resourceId, '[redacted]')
  assert.ok(!JSON.stringify(storage.listResourceSamples(runId)).includes('sk-or-v1-0123456789abcdef'))
})

test('noteEndpointProbe records distinct tested classes and never self-registers a 404 route', async t => {
  const { storage } = makeStore(t)
  const { runId } = await setupApprovedRun(storage)
  const ep = storage.upsertEndpoint({
    runId, scopeRevision: 1, origin, method: 'GET', pathTemplate: '/api/invoices/:id', source: 'spa_crawl',
  })
  const probe = (pathAndQuery: string, testedClass: string, status = 200) =>
    storage.noteEndpointProbe({ runId, scopeRevision: 1, origin, method: 'GET', pathAndQuery, testedClass, status })
  const first = probe('/api/invoices/42', 'diff:authz_matrix')
  assert.equal(first?.id, ep.id)
  assert.deepEqual(first?.testedClasses, ['diff:authz_matrix'])

  const both = ['diff:authz_matrix', 'replay:http_chain']
  assert.deepEqual(probe('/api/invoices/43', 'replay:http_chain')?.testedClasses, both)
  assert.deepEqual(probe('/api/invoices/44', 'diff:authz_matrix')?.testedClasses, both, 're-testing a class adds nothing')
  assert.equal(probe('/api/invoices/45', 'diff:authz_matrix', 404)?.id, ep.id, 'a 404 still counts on a recorded route')
  assert.equal(probe('/api/unknown', 'diff:authz_matrix', 404), null)

  const rows = storage.listEndpoints(runId, { origin })
  assert.equal(rows.length, 1, 'Concrete ids must normalize onto one route template')
})
