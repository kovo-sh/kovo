/**
 * temporal_revocation credential continuity: a cross-surface "revoked credential accepted" confirmation needs the
 * accepted secondary to present the pre-revocation baseline's credential. A secondary that re-authenticated (fresh
 * bearer / session cookie), swapped capability handles, carried no credential, or whose headers cannot be read proves
 * only that a new credential works, never that the revoked one outlived revocation.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  evaluateTemporalRevocation,
  type HostSignedRecord,
  type TemporalRevocationInput,
} from '../src/server/v8-oracle-families.ts'
import { sameBaselineCred } from '../src/server/kernel/support/v8-family-evidence.ts'

const T0 = 1_760_000_000_000
const OLD = { authorization: 'Bearer pat_live_gen1Qw7Lp2Kx9' }
const FRESH = { authorization: 'Bearer pat_live_gen2Zt5Rb8Nc1' }
const rec = (o: Partial<HostSignedRecord> & { id: string }): HostSignedRecord => ({
  hostSignature: `hmac-sha256:${o.id}:deadbeefcafebabe`,
  timestampMs: T0,
  status: 200,
  method: 'GET',
  route: '/api/v1/reports/q3',
  surface: 'http',
  actorId: 'member_a',
  requestHeaders: OLD,
  ...o,
})

function chain(
  sec: Partial<HostSignedRecord> = {},
  base: Partial<HostSignedRecord> = {},
  prim: Partial<HostSignedRecord> = {},
) {
  const input: TemporalRevocationInput = {
    credentialKind: 'pat',
    actorId: 'member_a',
    primarySurface: 'http',
    secondarySurface: 'sse',
    preRevocationBaseline: rec({ id: 'base', ...base }),
    revocationEvent: rec({
      id: 'rev',
      method: 'DELETE',
      route: '/api/v1/tokens/pat_1',
      status: 204,
      timestampMs: T0 + 100,
    }),
    primaryDeniedCheck: rec({ id: 'prim', status: 401, timestampMs: T0 + 200, ...prim }),
    secondarySuccess: rec({
      id: 'sec',
      surface: 'sse',
      route: '/events/reports',
      timestampMs: T0 + 300,
      artifactDigest: 'sha256:report-stream-payload',
      json: { records: [{ id: 'r1', title: 'Quarterly plan draft' }] },
      ...sec,
    }),
  }
  return evaluateTemporalRevocation(input)
}

test('@kernel temporal_revocation: the SAME pre-revocation credential accepted on the secondary surface confirms', () => {
  const res = chain()
  assert.equal(res.satisfied, true, res.reason)
})

test('@kernel temporal_revocation: a secondary success presenting a re-minted credential rejects', () => {
  for (const [label, sec] of [
    ['fresh bearer', { requestHeaders: FRESH }],
    ['fresh bearer beside the old one', { requestHeaders: { ...OLD, cookie: 'sid=gen2-session' } }],
    ['no credential at all', { requestHeaders: {} }],
    ['unreadable header map', { requestHeaders: { authorization: 7 } as never }],
  ] as const) {
    const res = chain(sec)
    assert.equal(res.satisfied, false, label)
    assert.match(res.reason, /credential_regenerated_after_revocation/, label)
  }
})

test('@kernel temporal_revocation: a baseline that carried no credential never binds the secondary', () => {
  const res = chain({ requestHeaders: {} }, { requestHeaders: {} })
  assert.equal(res.satisfied, false)
  assert.match(res.reason, /credential_regenerated_after_revocation/)
})

test('sameBaselineCred: capability handles bind only when equal and never override differing wire headers', () => {
  const cap = (h: string | null, hdrs: Record<string, string> = {}) => ({
    capabilityHandle: h,
    requestHeaders: hdrs,
  })
  assert.equal(sameBaselineCred(cap('cap:pat_1'), cap('cap:pat_1')), true)
  assert.equal(sameBaselineCred(cap('cap:pat_1'), cap('cap:pat_2')), false)
  assert.equal(sameBaselineCred(cap(null), cap('cap:pat_1')), false)
  assert.equal(sameBaselineCred(cap('cap:pat_1', OLD), cap('cap:pat_1', FRESH)), false)
  assert.equal(sameBaselineCred(cap('cap:pat_1', OLD), cap(null, OLD)), true)
  assert.equal(sameBaselineCred(cap('cap:pat_1', OLD), cap('cap:pat_2', OLD)), false)
  assert.equal(sameBaselineCred(undefined, cap('cap:pat_1')), false)
  assert.equal(sameBaselineCred(cap('[redacted]'), cap('[redacted]')), false)
})

test('@kernel temporal_revocation (R3-05): redacted/scrubbed, bare-scheme, and CR/LF-injected credential headers fail closed', () => {
  for (const [label, hdrs] of [
    ['redacted bearer', { authorization: 'Bearer [REDACTED]' }],
    ['overflow-redacted bearer', { authorization: 'Bearer [redacted:secret_overflow]' }],
    ['angle-bracket scrubbed bearer', { authorization: 'Bearer <scrubbed>' }],
    ['masked stars bearer', { authorization: 'Bearer ***' }],
    ['bare bearer scheme', { authorization: 'Bearer' }],
    ['redacted session cookie beside static cookie', { cookie: 'theme=dark; sid=[redacted]' }],
    ['quoted scrubbed cookie', { cookie: 'sid="<scrubbed>"' }],
    ['empty cookie value only', { cookie: 'sid=' }],
  ] as const) {
    const res = chain({ requestHeaders: hdrs }, { requestHeaders: hdrs })
    assert.equal(res.satisfied, false, label)
    assert.match(res.reason, /credential_regenerated_after_revocation/, label)
  }

  // Delimiter collision: a single header carrying "\ncookie:..." must never match two separate headers.
  const collision = chain(
    { requestHeaders: { authorization: 'Bearer pat_live_gen1\ncookie:sid=a' } },
    { requestHeaders: { authorization: 'Bearer pat_live_gen1', cookie: 'sid=a' } },
  )
  assert.equal(collision.satisfied, false)
  assert.match(collision.reason, /credential_regenerated_after_revocation/)
})

test('@kernel temporal_revocation (R3-05): stale-generation split also binds secondary wire credentials to the baseline', () => {
  const staleChain = (secHeaders: Record<string, string>) =>
    evaluateTemporalRevocation({
      credentialKind: 'pat',
      actorId: 'member_a',
      primarySurface: 'http',
      secondarySurface: 'http',
      preRevocationBaseline: rec({
        id: 'stale-base',
        capabilityHandle: 'cap:sess_1',
        requestHeaders: OLD,
      }),
      revocationEvent: rec({
        id: 'stale-rev',
        method: 'DELETE',
        route: '/api/v1/tokens/pat_1',
        entityId: 'member_a',
        status: 204,
        timestampMs: T0 + 100,
      }),
      primaryDeniedCheck: rec({
        id: 'stale-prim',
        status: 401,
        timestampMs: T0 + 200,
        capabilityHandle: 'cap:sess_2',
        requestHeaders: { authorization: 'Bearer pat_revoked_check' },
      }),
      secondarySuccess: rec({
        id: 'stale-sec',
        timestampMs: T0 + 300,
        capabilityHandle: 'cap:sess_1',
        requestHeaders: secHeaders,
        json: { secretBalance: 900 },
      }),
    })

  const reminted = staleChain(FRESH)
  assert.equal(reminted.satisfied, false)
  assert.match(reminted.reason, /credential_regenerated_after_revocation/)

  const cleanTwin = staleChain(OLD)
  assert.equal(cleanTwin.satisfied, true, cleanTwin.reason)
})

test('@kernel temporal_revocation (R3-05): non-stale primaryDeniedCheck must present the baseline credential', () => {
  for (const [label, prim] of [
    ['different PAT denied on primary', { requestHeaders: FRESH }],
    ['unauthenticated primary denial', { requestHeaders: {} }],
    ['redacted primary credential', { requestHeaders: { authorization: 'Bearer [REDACTED]' } }],
  ] as const) {
    const res = chain({}, {}, prim)
    assert.equal(res.satisfied, false, label)
    assert.match(res.reason, /revocation_event_not_a_revocation/, label)
  }
  const cleanTwin = chain({}, {}, { requestHeaders: OLD })
  assert.equal(cleanTwin.satisfied, true, cleanTwin.reason)
})

test('@kernel temporal_revocation (R3-05): stale-generation split rejects identical wire credentials even with distinct capability handles on both sides', () => {
  const res = evaluateTemporalRevocation({
    credentialKind: 'pat',
    actorId: 'member_a',
    primarySurface: 'http',
    secondarySurface: 'http',
    preRevocationBaseline: rec({
      id: 'samewire-base',
      capabilityHandle: 'cap:sess_1',
      requestHeaders: OLD,
    }),
    revocationEvent: rec({
      id: 'samewire-rev',
      method: 'DELETE',
      route: '/api/v1/tokens/pat_1',
      entityId: 'member_a',
      status: 204,
      timestampMs: T0 + 100,
    }),
    primaryDeniedCheck: rec({
      id: 'samewire-prim',
      status: 401,
      timestampMs: T0 + 200,
      capabilityHandle: 'cap:sess_2',
      requestHeaders: OLD,
    }),
    secondarySuccess: rec({
      id: 'samewire-sec',
      timestampMs: T0 + 300,
      capabilityHandle: 'cap:sess_1',
      requestHeaders: OLD,
      json: { secretBalance: 900 },
    }),
  })
  assert.equal(
    res.satisfied,
    false,
    'identical wire header on prim and sec is not a generation split',
  )
})

test('@kernel temporal_revocation (R3-05): truncated redaction, partial masking, quoted placeholders, and non-string handles fail closed', () => {
  for (const [label, hdrs] of [
    ['truncated vault redaction marker', { authorization: 'Bearer [redacted:cap:long_truncated' }],
    ['partially masked bearer suffix', { authorization: 'Bearer pat_live_***' }],
    ['partially masked bearer prefix', { authorization: 'Bearer ***1234' }],
    ['partially masked cookie value', { cookie: 'sid=tok_***' }],
    ['quoted scrubbed non-cookie header', { 'x-api-key': '"<scrubbed>"' }],
    ['quoted redacted bearer', { authorization: 'Bearer "<redacted>"' }],
  ] as const) {
    const res = chain({ requestHeaders: hdrs }, { requestHeaders: hdrs }, { requestHeaders: hdrs })
    assert.equal(res.satisfied, false, label)
    assert.match(res.reason, /credential_regenerated_after_revocation/, label)
  }
  assert.equal(
    sameBaselineCred(
      { requestHeaders: OLD, capabilityHandle: 42 as never },
      { requestHeaders: OLD, capabilityHandle: null },
    ),
    false,
  )
})
