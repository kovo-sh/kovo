/**
 * Rung-1 (<5s) wire-first ledger contract: batched GraphQL exchanges never witness while the single-operation twin does,
 * and the persona order leaves an undeclared side unordered while its operations stay uncovered.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  createPersonaRankPort,
  type PersonaDenialWitness,
} from '../src/server/core/auth/persona-rank.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import {
  type SequentialDenialExchange,
  recordSequential,
} from './helpers/live-denial-sequential.ts'
import { sentHeadersOf } from '../src/server/boundary/transport/broker-outbound-request-plane.ts'

const ORIGIN = 'http://app.local'
const JSON_HDR = { 'content-type': 'application/json' }
let n = 0
const ex = (over: Partial<SequentialDenialExchange>): SequentialDenialExchange => ({
  exchangeId: `wf_${(n += 1)}`,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/api/admin/reports',
  status: 200,
  credKey: 'owner',
  tenant: 'acme',
  requestHeaders: sentHeadersOf({ accept: 'application/json' }),
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify({ reports: [{ id: 1, title: 'q1' }] }),
  ...over,
})
const newLedger = (): LiveRoleDenialLedger => new LiveRoleDenialLedger({})
test('batched GraphQL exchanges never witness; the single-operation twin pairs', () => {
  const gql = (credKey: string, status: number, body: string, resp: string) =>
    ex({
      credKey,
      status,
      method: 'POST',
      pathAndQuery: '/graphql',
      requestHeaders: sentHeadersOf({ 'content-type': 'application/json' }),
      requestBody: body,
      responseBody: resp,
    })
  const batch = JSON.stringify([{ query: 'query A { a }' }, { query: 'query B { b }' }])
  const batched = newLedger()
  recordSequential(batched, gql('owner', 200, batch, '[{"data":{"a":1}},{"data":{"b":2}}]'))
  recordSequential(batched, gql('member', 403, batch, '{"error":"forbidden"}'))
  assert.equal(batched.pairsRecorded, 0)
  assert.equal(batched.witnesses().length, 0)
  const single = JSON.stringify({ query: 'query A { a }' })
  const one = newLedger()
  recordSequential(one, gql('owner', 200, single, '{"data":{"a":1}}'))
  recordSequential(one, gql('member', 403, single, '{"error":"forbidden"}'))
  assert.equal(one.pairsRecorded, 1)
  // pmr-ce4bc4bb989b (R1): pairs() exposes no field its seam-surface consumer drops (no hollow operationKey/roundId).
  assert.deepEqual(Object.keys(one.pairs()[0]!).sort(), [
    'kind',
    'memberCredKey',
    'memberExchangeId',
    'memberStatus',
    'method',
    'origin',
    'ownerCredKey',
    'ownerExchangeId',
    'pathAndQuery',
    'tenant',
  ])
})

test('PersonaRankPort exposes only outranks; rule-4 coverage gap keeps an undeclared side unordered', () => {
  // pmr-1e5bc5482a1d: a planner-facing coverage-gap method had no production reader (hollow wiring); the port's
  // surface is exactly what the settlement reads.
  const roles: Record<string, string> = {
    guest: 'guest',
    viewer: 'viewer',
    rev: 'clinical_reviewer',
  }
  const real = (owner: string, member: string, path: string): PersonaDenialWitness => ({
    tenant: 'acme',
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: path,
    ownerExchange: { persona: owner },
    memberExchange: { persona: member },
  })
  const base = [real('rev', 'guest', '/api/a'), real('guest', 'viewer', '/api/b')]
  const port = createPersonaRankPort({
    vetoWitnesses: [],
    rawRoleOf: () => null,
    roleOf: p => roles[p] ?? null,
    witnesses: base,
  })
  assert.deepEqual(Object.keys(port), ['outranks'])
  assert.equal(port.outranks('rev', 'guest', 'acme'), false)
  assert.equal(port.outranks('rev', 'rev', 'acme'), false)
  const probed = createPersonaRankPort({
    vetoWitnesses: [],
    rawRoleOf: () => null,
    roleOf: p => roles[p] ?? null,
    witnesses: [...base, real('rev', 'viewer', '/api/b')],
  })
  assert.equal(probed.outranks('rev', 'guest', 'acme'), true)
})
