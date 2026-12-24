/**
 * P1 candidate 5 proof (completion-order-straddle): `evaluateTemporalRevocation` ranks its window by `timestampMs`
 * only (`sealRecs(..., true)`), dropping the hydrated `startedAt` / `endedAt` host spans. A secondary request sent
 * while the revocation was still in flight (sec.sent < rev.done) straddles the revocation and must order nothing,
 * as `checkConservationWindow` already enforces for the same record type. Clean twin: the secondary is sent after
 * the revocation completed and still confirms.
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
// Each record's single host stamp is its completion instant (`toOracleRecord` keeps `timestampMs` apart from the span).
const span = (startedAt: number, endedAt: number) => ({ timestampMs: endedAt, startedAt, endedAt })

const input = (secStartOffset: number): TemporalRevocationInput => ({
  credentialKind: 'pat',
  credentialHandle: 'cap:pat_01',
  primarySurface: 'http',
  secondarySurface: 'sse',
  preRevocationBaseline: rec({
    id: 'pre-1',
    route: '/api/projects',
    capabilityHandle: 'cap:pat_01',
    ...span(T0, T0 + 50),
  }),
  // The revocation is in flight from T0+100 until it commits at T0+1000.
  revocationEvent: rec({
    id: 'rev-1',
    method: 'DELETE',
    route: '/api/tokens/pat_01',
    status: 204,
    ...span(T0 + 100, T0 + 1000),
  }),
  primaryDeniedCheck: rec({
    id: 'prim-1',
    route: '/api/projects',
    status: 401,
    capabilityHandle: 'cap:pat_01',
    ...span(T0 + 1100, T0 + 1150),
  }),
  secondarySuccess: rec({
    id: 'sec-1',
    surface: 'sse',
    route: '/events/stream',
    capabilityHandle: 'cap:pat_01',
    artifactDigest: 'sha256:sse-event-payload',
    json: { records: [{ id: 'r1', title: 'Quarterly plan draft' }] },
    ...span(T0 + secStartOffset, T0 + 1250),
  }),
})

test('a secondary request sent while the revocation was in flight straddles it and never confirms', () => {
  // sec is sent at T0+300, before the revocation commits at T0+1000 (spans overlap), yet its single stamp (T0+1250)
  // ranks after the revocation's (T0+1000) and the primary's (T0+1150).
  const res = evaluateTemporalRevocation(input(300))
  assert.equal(res.satisfied, false, `straddling secondary confirmed as ${res.reason}`)
  assert.equal(res.reason, 'secondary_access_precedes_verified_revocation')
})

test('clean twin: a secondary sent after the revocation completed still confirms', () => {
  const res = evaluateTemporalRevocation(input(1160))
  assert.equal(res.satisfied, true, res.reason)
  assert.equal(res.reason, 'revoked_credential_accepted_on_secondary_surface')
})
