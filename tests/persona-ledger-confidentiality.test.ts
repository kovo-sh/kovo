/**
 * Persona ledger confidentiality: session / nonce / request-correlation identifiers and credential material are never
 * entity ids. `sessionId` / `nonceId` (absent from the vault's secret-field grammar) stay excluded by
 * `extractDeepEntityIds`' own non-entity key set, and registered secret values are refused under any key.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { extractDeepEntityIds } from '../src/server/engine/deep-entity-ids.ts'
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

test('registered secret values are refused even under an entity-shaped key', () => {
  const payload = { project: { id: PROJECT } }
  const secrets = [{ placeholder: '[persona:cookie]', value: PROJECT }]
  assert.deepEqual(extractDeepEntityIds(payload, { path: '/api/projects', secrets }), [])
  assert.equal(extractDeepEntityIds(payload, { path: '/api/projects' }).length, 1)
})
