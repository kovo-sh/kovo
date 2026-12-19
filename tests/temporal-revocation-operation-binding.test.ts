/**
 * temporal_revocation: the pre-revocation 2xx baseline proves the revocation only for the operation it ran. The
 * post-revocation denial must be the same decoded operation (GraphQL / RPC op) and the same request plane (query),
 * otherwise a check that was always forbidden stands in for a revoked one.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  evaluateTemporalRevocation,
  type HostSignedRecord,
} from '../src/server/v8-oracle-families.ts'

const T0 = 1_760_000_000_000
const rec = (o: Partial<HostSignedRecord> & { id: string }): HostSignedRecord => ({
  hostSignature: `hmac-sha256:${o.id}:deadbeefcafebabe`,
  timestampMs: T0,
  status: 200,
  method: 'GET',
  surface: 'http',
  actorId: 'user_7',
  requestHeaders: { cookie: 'sid=user7-session' },
  ...o,
})
const gql = (id: string, ts: number, status: number, query: string): HostSignedRecord =>
  rec({
    id,
    timestampMs: ts,
    status,
    method: 'POST',
    route: '/graphql',
    pathAndQuery: '/graphql',
    surface: 'graphql',
    requestHeaders: { 'content-type': 'application/json', cookie: 'sid=user7-session' },
    requestBody: JSON.stringify({ query }),
  })
const ME = 'query Me { me { id email } }'
const ADMIN = 'mutation PurgeAuditLog { purgeAuditLog { ok } }'
const revoke = rec({
  id: 'rev',
  method: 'POST',
  route: '/api/sessions/revoke',
  timestampMs: T0 + 100,
})
const secondary = rec({
  id: 'sec',
  route: '/api/profile',
  timestampMs: T0 + 300,
  json: { email: 'u7@example.test' },
})

function run(base: HostSignedRecord, prim: HostSignedRecord, primarySurface: 'graphql' | 'http') {
  return evaluateTemporalRevocation({
    credentialKind: 'session',
    actorId: 'user_7',
    primarySurface,
    secondarySurface: primarySurface === 'graphql' ? 'http' : 'sse',
    preRevocationBaseline: base,
    revocationEvent: revoke,
    primaryDeniedCheck: prim,
    secondarySuccess:
      primarySurface === 'graphql' ? secondary : { ...secondary, surface: 'sse', route: '/events' },
  })
}

test('temporal_revocation: a 2xx query baseline never proves the revocation of an always-forbidden mutation', () => {
  const res = run(gql('base', T0, 200, ME), gql('prim', T0 + 200, 403, ADMIN), 'graphql')
  assert.equal(res.satisfied, false, res.reason)
})

test('temporal_revocation: a REST baseline on another query-selected scope never proves the revocation', () => {
  const base = rec({
    id: 'base',
    route: '/api/v1/records',
    pathAndQuery: '/api/v1/records?scope=own',
  })
  const prim = rec({
    id: 'prim',
    route: '/api/v1/records',
    pathAndQuery: '/api/v1/records?scope=all',
    status: 403,
    timestampMs: T0 + 200,
  })
  assert.equal(run(base, prim, 'http').satisfied, false)
})

test('temporal_revocation: a baseline on a normalizer-alias sibling path never proves the revocation', () => {
  const prim = rec({ id: 'prim', route: '/api/v1/records/r1', status: 403, timestampMs: T0 + 200 })
  for (const p of ['/api/v1/records//r1', '/api/v1/records/r1;v=pub', '/api/v1/records/x/../r1']) {
    const base = rec({ id: 'base', route: p, pathAndQuery: p })
    assert.equal(
      run(base, { ...prim, pathAndQuery: '/api/v1/records/r1' }, 'http').satisfied,
      false,
      p,
    )
  }
})

test('temporal_revocation clean twins: the same operation and query denied after revocation still confirm', () => {
  const g = run(gql('base', T0, 200, ME), gql('prim', T0 + 200, 403, ME), 'graphql')
  assert.equal(g.satisfied, true, g.reason)
  const base = rec({
    id: 'base',
    route: '/api/v1/records',
    pathAndQuery: '/api/v1/records?scope=own',
  })
  const prim = rec({
    id: 'prim',
    route: '/api/v1/records',
    pathAndQuery: '/api/v1/records?scope=own',
    status: 403,
    timestampMs: T0 + 200,
  })
  const r = run(base, prim, 'http')
  assert.equal(r.satisfied, true, r.reason)
})
