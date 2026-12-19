/**
 * QA 9f2b16c94 n6: `evaluateTemporalRevocation` took any 3xx revocation response as an acknowledgement. A revocation
 * request answered with a login redirect (the request was refused, nothing was revoked) still opened the
 * baseline < revocation < primary < secondary window. The revocation acknowledgement now excludes every response
 * `authDeniedStatus` reads as an auth denial; a PRG 3xx to a non-login page and a 2xx still acknowledge.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  evaluateTemporalRevocation,
  type HostSignedRecord,
  type TemporalRevocationInput,
} from '../src/server/v8-oracle-families.ts'

const T0 = 1_760_000_000_000
const rec = (o: Partial<HostSignedRecord> & { id: string }): HostSignedRecord => ({
  hostSignature: `hmac-sha256:${o.id}:deadbeefcafebabe`,
  timestampMs: T0,
  status: 200,
  method: 'GET',
  route: '/api/resource',
  surface: 'http',
  ...o,
})

const input = (rev: Partial<HostSignedRecord>): TemporalRevocationInput => ({
  credentialKind: 'pat',
  credentialHandle: 'cap:pat_01',
  primarySurface: 'http',
  secondarySurface: 'sse',
  preRevocationBaseline: rec({
    id: 'pre-1',
    route: '/api/projects',
    timestampMs: T0,
    capabilityHandle: 'cap:pat_01',
  }),
  revocationEvent: rec({
    id: 'rev-1',
    method: 'DELETE',
    route: '/api/tokens/pat_01',
    status: 204,
    timestampMs: T0 + 100,
    ...rev,
  }),
  primaryDeniedCheck: rec({
    id: 'prim-1',
    route: '/api/projects',
    status: 401,
    timestampMs: T0 + 200,
    capabilityHandle: 'cap:pat_01',
  }),
  secondarySuccess: rec({
    id: 'sec-1',
    surface: 'sse',
    route: '/events/stream',
    timestampMs: T0 + 300,
    capabilityHandle: 'cap:pat_01',
    artifactDigest: 'sha256:sse-event-payload',
    json: { records: [{ id: 'r1', title: 'Quarterly plan draft' }] },
  }),
})

test('a revocation answered with a login redirect is not an acknowledgement', () => {
  for (const location of ['/login', '/login?next=%2Fsettings%2Ftokens']) {
    const res = evaluateTemporalRevocation(input({ status: 302, responseHeaders: { location } }))
    assert.equal(res.satisfied, false, location)
    assert.equal(res.reason, 'revocation_event_not_confirmed', location)
  }
})

test('clean twins: a 2xx revocation and a PRG 3xx to a non-login page still acknowledge', () => {
  assert.equal(evaluateTemporalRevocation(input({})).satisfied, true)
  const prg = evaluateTemporalRevocation(
    input({ status: 303, responseHeaders: { location: '/settings/tokens' } }),
  )
  assert.equal(prg.satisfied, true, prg.reason)
})
