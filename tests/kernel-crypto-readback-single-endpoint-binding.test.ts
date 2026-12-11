/**
 * BH50 (kernel lane): on a shared GraphQL/RPC endpoint the request path never addresses the object, so a readback is
 * bound to a target only by the target's exact entity id — never by the endpoint's route family alone.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { isReadbackBoundToTarget } from '../src/server/kernel/invariants/crypto-forgery.ts'

const ORIGIN = 'https://api.example.test'
const ex = (
  exchangeId: string,
  method: string,
  path: string,
  requestJson: unknown,
  json: unknown,
  entityId?: string,
): HostTranscriptEntry =>
  ({
    exchangeId,
    origin: ORIGIN,
    timestampMs: 100,
    actorPersona: 'alice',
    ...(entityId ? { entityId } : {}),
    step: {
      id: exchangeId,
      arm: 'probe',
      method,
      pathAndQuery: path,
      status: 200,
      actor: { handle: 'alice', role: null, tenant: null, auth: 'bearer', sameSite: null },
      requestHeaders: { 'content-type': 'application/json' },
      ...(requestJson !== undefined ? { requestJson } : {}),
      json,
    },
  }) as HostTranscriptEntry

const target = ex(
  'mut',
  'POST',
  '/graphql',
  { query: 'mutation { renameDoc(id: "doc_a1", title: "t") { id } }' },
  { data: { renameDoc: { id: 'doc_a1' } } },
  'doc_a1',
)

test('@kernel BH50 an unrelated GraphQL query is never bound to a GraphQL mutation target', () => {
  const rb = ex(
    'rb',
    'POST',
    '/graphql',
    { query: 'query { team(id: "team_z9") { id name } }' },
    { data: { team: { id: 'team_z9', name: 'z' } } },
  )
  assert.equal(isReadbackBoundToTarget(rb, target), false)
})

test('@kernel BH50 clean twin: a GraphQL readback carrying the target entity id binds', () => {
  const rb = ex(
    'rb',
    'POST',
    '/graphql',
    { query: 'query { doc(id: "doc_a1") { id title } }' },
    { data: { doc: { id: 'doc_a1', title: 't' } } },
  )
  assert.equal(isReadbackBoundToTarget(rb, target), true)
})

test('@kernel BH50 REST route-family binding is unchanged (same item, no id conflict)', () => {
  const rest = ex('w', 'PATCH', '/v1/docs/doc_a1', { title: 't' }, { id: 'doc_a1' })
  const rb = ex('rb', 'GET', '/v1/docs/doc_a1', undefined, { title: 't' })
  assert.equal(isReadbackBoundToTarget(rb, rest), true)
  const other = ex('rb2', 'GET', '/v1/docs/doc_b2', undefined, { title: 't' })
  assert.equal(isReadbackBoundToTarget(other, rest), false)
})
