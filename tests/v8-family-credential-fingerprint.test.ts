/**
 * temporal_revocation never binds a scrubbed (`[redacted]`) credential plane. No signed host entry carries a broker
 * credential fingerprint (`HydratableEntry` has no such field), so the kernel ignores any `credentialFingerprint` an
 * input carries: hydration never copies one, and a matching one never lifts a scrubbed plane into a bind (0 FP).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  evaluateTemporalRevocation,
  type HostSignedRecord,
  type TemporalRevocationInput,
} from '../src/server/v8-oracle-families.ts'
import { sameBaselineCred } from '../src/server/kernel/support/v8-family-evidence.ts'
import { toOracleRecord } from '../src/server/kernel/support/hydrate-2.ts'
import type { HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'

const T0 = 1_760_000_000_000
const FP_A = 'a'.repeat(64)
const SCRUBBED = { cookie: 'sid=[redacted]' }
const READABLE = { authorization: 'Bearer pat_live_gen1Qw7Lp2Kx9' }
type Hdrs = Record<string, string>
/** A record smuggling an unsigned `credentialFingerprint` beside its headers. */
const withFp = <T extends object>(o: T, fp: string = FP_A): T => ({
  ...o,
  credentialFingerprint: fp,
})
const rec = (o: Partial<HostSignedRecord> & { id: string }): HostSignedRecord =>
  withFp({
    hostSignature: `hmac-sha256:${o.id}:deadbeefcafebabe`,
    timestampMs: T0,
    status: 200,
    method: 'GET',
    route: '/api/v1/reports/q3',
    surface: 'http',
    actorId: 'member_a',
    requestHeaders: SCRUBBED,
    ...o,
  } as HostSignedRecord)

function chain(sec: Hdrs, base: Hdrs, prim: Hdrs) {
  const input: TemporalRevocationInput = {
    credentialKind: 'session',
    actorId: 'member_a',
    primarySurface: 'http',
    secondarySurface: 'sse',
    preRevocationBaseline: rec({ id: 'base', requestHeaders: base }),
    revocationEvent: rec({
      id: 'rev',
      method: 'POST',
      route: '/api/v1/logout',
      status: 204,
      timestampMs: T0 + 100,
    }),
    primaryDeniedCheck: rec({
      id: 'prim',
      status: 401,
      timestampMs: T0 + 200,
      requestHeaders: prim,
    }),
    secondarySuccess: rec({
      id: 'sec',
      surface: 'sse',
      route: '/events/reports',
      timestampMs: T0 + 300,
      artifactDigest: 'sha256:report-stream-payload',
      json: { account: 'private-record' },
      requestHeaders: sec,
    }),
  }
  return evaluateTemporalRevocation(input)
}

test('@kernel temporal_revocation: scrubbed headers never bind, even with matching fingerprints (0 FP)', () => {
  const res = chain(SCRUBBED, SCRUBBED, SCRUBBED)
  assert.equal(res.satisfied, false)
  assert.match(res.reason, /credential_regenerated_after_revocation/)
})

test('@kernel temporal_revocation: a readable bearer beside a scrubbed cookie rejects; the readable twin confirms', () => {
  const hdrs = { ...READABLE, cookie: 'sid=[redacted]' }
  const res = chain(hdrs, hdrs, hdrs)
  assert.equal(res.satisfied, false)
  assert.match(res.reason, /credential_regenerated_after_revocation/)
  const cleanTwin = chain(READABLE, READABLE, READABLE)
  assert.equal(cleanTwin.satisfied, true, cleanTwin.reason)
})

test('sameBaselineCred: a carried fingerprint neither binds a scrubbed plane nor vetoes a readable one', () => {
  const cb = (fp: string, requestHeaders: Hdrs) =>
    withFp({ requestHeaders } as Parameters<typeof sameBaselineCred>[0] & object, fp)
  assert.equal(sameBaselineCred(cb(FP_A, SCRUBBED), cb(FP_A, SCRUBBED)), false)
  assert.equal(sameBaselineCred(cb(FP_A, READABLE), cb(FP_A, READABLE)), true)
  assert.equal(sameBaselineCred(cb(FP_A, READABLE), cb('b'.repeat(64), READABLE)), true)
})

test('toOracleRecord: hydration never copies an entry-supplied credentialFingerprint', () => {
  const entry = {
    exchangeId: 'ex-1',
    timestampMs: T0,
    step: {
      arm: 'probe',
      method: 'GET',
      route: '/api/v1/reports/q3',
      status: 200,
      actor: {},
      requestHeaders: SCRUBBED,
    },
    credentialFingerprint: FP_A,
  } as HydratableEntry
  assert.equal('credentialFingerprint' in toOracleRecord(entry, 'sig'), false)
})
