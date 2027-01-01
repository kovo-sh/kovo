/**
 * temporal_revocation partial-revocation-as-full (P1 proof): narrowing a PAT's scopes (PATCH on the token, 200)
 * denies the admin surface the removed scope covered, while a project read the remaining scope still allows keeps
 * succeeding. That is a clean app: the credential was never revoked for the secondary surface, so the oracle must not
 * confirm `revoked_credential_accepted_on_secondary_surface`. The clean-twin positive (the token is DELETEd outright,
 * the same sealed capability still reads a distinct surface) must keep confirming.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  evaluateTemporalRevocation,
  type HostSignedRecord,
  type TemporalRevocationInput,
} from '../src/server/v8-oracle-families.ts'

const T0 = 1_760_000_000_000
const CRED = { authorization: 'Bearer pat_live_gen1Qw7Lp2Kx9' }
const CAP = 'cap:T'
const rec = (o: Partial<HostSignedRecord> & { id: string }): HostSignedRecord => ({
  hostSignature: `hmac-sha256:${o.id}:deadbeefcafebabe`,
  timestampMs: T0,
  status: 200,
  method: 'GET',
  route: '/admin/audit',
  surface: 'http',
  actorId: 'member_a',
  capabilityHandle: CAP,
  requestHeaders: CRED,
  ...o,
})

function chain(
  revocation: Partial<HostSignedRecord>,
  arms: {
    primary?: Partial<HostSignedRecord>
    secondary?: Partial<HostSignedRecord>
    secondarySurface?: TemporalRevocationInput['secondarySurface']
  } = {},
) {
  const { status: _denied, ...primaryRequest } = arms.primary ?? {}
  const input: TemporalRevocationInput = {
    credentialKind: 'pat',
    credentialHandle: CAP,
    actorId: 'member_a',
    primarySurface: 'http',
    secondarySurface: arms.secondarySurface ?? 'http',
    preRevocationBaseline: rec({
      id: 'base',
      json: { events: [{ id: 'ev1', action: 'login' }] },
      ...primaryRequest,
    }),
    revocationEvent: rec({
      id: 'rev',
      route: '/api/v1/tokens/pat_1',
      timestampMs: T0 + 100,
      ...revocation,
    }),
    primaryDeniedCheck: rec({ id: 'prim', status: 403, timestampMs: T0 + 200, ...arms.primary }),
    secondarySuccess: rec({
      id: 'sec',
      route: '/projects',
      timestampMs: T0 + 300,
      artifactDigest: 'sha256:project-list-payload',
      json: { records: [{ id: 'p1', title: 'Quarterly roadmap draft' }] },
      ...(arms.secondarySurface ? { surface: arms.secondarySurface } : {}),
      ...arms.secondary,
    }),
  }
  return evaluateTemporalRevocation(input)
}

test('@kernel temporal_revocation: a scope-narrowing PATCH on the token never confirms a still-allowed surface', () => {
  const res = chain({
    method: 'PATCH',
    status: 200,
    requestBody: JSON.stringify({ scopes: ['projects:read'] }),
    json: { id: 'pat_1', scopes: ['projects:read'] },
  } as Partial<HostSignedRecord>)
  assert.equal(
    res.satisfied,
    false,
    `partial scope narrowing confirmed as full revocation: ${res.reason}`,
  )
})

test('@kernel temporal_revocation (clean-twin positive): a DELETEd token still accepted on a distinct surface confirms', () => {
  const res = chain({ method: 'DELETE', status: 204 })
  assert.equal(res.satisfied, true, res.reason)
})

const NARROWED: Partial<HostSignedRecord> = {
  method: 'PATCH',
  status: 200,
  json: { id: 'pat_1', scopes: ['projects:read'] },
}

test('@kernel temporal_revocation: a partial update never confirms an access the 403 does not cover', () => {
  const put = { ...NARROWED, method: 'PUT' }
  const lostWrite = { primary: { method: 'DELETE', route: '/projects/p1' } }
  const cases: [string, ReturnType<typeof chain>][] = [
    ['PUT on the same surface', chain(put)],
    ['an unrelated path on another surface', chain(NARROWED, { secondarySurface: 'sse' })],
    [
      'a path that only shares a prefix string',
      chain(NARROWED, { secondarySurface: 'sse', secondary: { route: '/admin/audit-help' } }),
    ],
    [
      'a lost write scope, then a read of the same record',
      chain(NARROWED, {
        ...lostWrite,
        secondarySurface: 'sse',
        secondary: { route: '/projects/p1' },
      }),
    ],
    [
      'a lost write scope, then a read below the same record',
      chain(NARROWED, {
        ...lostWrite,
        secondarySurface: 'sse',
        secondary: { route: '/projects/p1/events' },
      }),
    ],
  ]
  for (const [name, res] of cases) {
    assert.equal(res.satisfied, false, name)
    assert.equal(res.reason, 'revocation_event_not_a_revocation', name)
  }
})

test('@kernel temporal_revocation (positives): a partial update confirms when the refusal covers the secondary', () => {
  const cases: [string, ReturnType<typeof chain>][] = [
    // 401: the credential itself stopped authenticating, so no surface may accept it (PATCH { revoked: true }).
    ['401 primary', chain(NARROWED, { primary: { status: 401 } })],
    [
      'the denied read itself on another surface',
      chain(NARROWED, { secondarySurface: 'sse', secondary: { route: '/admin/audit' } }),
    ],
    [
      'the denied read on another surface, its path in another letter case',
      chain(NARROWED, { secondarySurface: 'sse', secondary: { route: '/Admin/Audit/' } }),
    ],
    [
      'a read below the denied path on another surface',
      chain(NARROWED, {
        secondarySurface: 'async_job',
        secondary: { route: '/admin/audit/job_7/download' },
      }),
    ],
  ]
  for (const [name, res] of cases) assert.equal(res.satisfied, true, `${name}: ${res.reason}`)
})
