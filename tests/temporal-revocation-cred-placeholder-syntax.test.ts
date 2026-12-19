/**
 * temporal_revocation credential readability: only placeholder SYNTAX (`[redacted]`, `<scrubbed>`, `***`, `•••`) marks
 * a credential header value as unreadable. Ordinary English cookie/header values (`sidebar=hidden`, `panel=masked`)
 * are wire data, never redaction placeholders, so an identical baseline credential carried beside them must still
 * bind (pmr-dc72289dbc6f), while a re-minted credential beside the same benign cookie still rejects.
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
const rec = (o: Partial<HostSignedRecord> & { id: string }): HostSignedRecord => ({
  hostSignature: `hmac-sha256:${o.id}:deadbeefcafebabe`,
  timestampMs: T0,
  status: 200,
  method: 'GET',
  route: '/api/v1/reports/q3',
  surface: 'http',
  actorId: 'member_a',
  ...o,
})

function chain(baseHdrs: Record<string, string>, secHdrs: Record<string, string>) {
  const input: TemporalRevocationInput = {
    credentialKind: 'pat',
    actorId: 'member_a',
    primarySurface: 'http',
    secondarySurface: 'sse',
    preRevocationBaseline: rec({ id: 'base', requestHeaders: baseHdrs }),
    revocationEvent: rec({
      id: 'rev',
      method: 'DELETE',
      route: '/api/v1/tokens/pat_1',
      status: 204,
      timestampMs: T0 + 100,
      requestHeaders: baseHdrs,
    }),
    primaryDeniedCheck: rec({
      id: 'prim',
      status: 401,
      timestampMs: T0 + 200,
      requestHeaders: baseHdrs,
    }),
    secondarySuccess: rec({
      id: 'sec',
      surface: 'sse',
      route: '/events/reports',
      timestampMs: T0 + 300,
      artifactDigest: 'sha256:report-stream-payload',
      json: { records: [{ id: 'r1', title: 'Quarterly plan draft' }] },
      requestHeaders: secHdrs,
    }),
  }
  return evaluateTemporalRevocation(input)
}

const BENIGN_WORD_VALUES = ['hidden', 'masked', 'redacted', 'scrubbed', 'omitted'] as const

test('@kernel temporal_revocation: an identical credential beside a benign English-word cookie value confirms', () => {
  for (const word of BENIGN_WORD_VALUES) {
    const hdrs = { cookie: `sid=sess_live_gen1Qw7Lp2Kx9; sidebar=${word}` }
    const res = chain(hdrs, hdrs)
    assert.equal(res.satisfied, true, `${word}: ${res.reason}`)
    assert.equal(sameBaselineCred({ requestHeaders: hdrs }, { requestHeaders: hdrs }), true, word)
  }
  const xHdr = { 'x-api-key': 'hidden' }
  assert.equal(sameBaselineCred({ requestHeaders: xHdr }, { requestHeaders: xHdr }), true)
})

test('@kernel temporal_revocation: a re-minted credential beside the same benign cookie still rejects', () => {
  const res = chain(
    { cookie: 'sid=sess_live_gen1Qw7Lp2Kx9; sidebar=hidden' },
    { cookie: 'sid=sess_live_gen2Zt5Rb8Nc1; sidebar=hidden' },
  )
  assert.equal(res.satisfied, false)
  assert.match(res.reason, /credential_regenerated_after_revocation/)
})

test('@kernel temporal_revocation: placeholder syntax beside a benign cookie still fails closed', () => {
  for (const sid of ['[redacted]', '<scrubbed>', '***', '•••', '"[REDACTED]"']) {
    const hdrs = { cookie: `sid=${sid}; sidebar=hidden` }
    const res = chain(hdrs, hdrs)
    assert.equal(res.satisfied, false, sid)
    assert.match(res.reason, /credential_regenerated_after_revocation/, sid)
  }
})

test('@kernel temporal_revocation (R3-05): angle-bracket scrubbed Authorization beside a readable benign-word Cookie still fails closed', () => {
  const scrubbed = { authorization: 'Bearer <scrubbed>', cookie: 'sidebar=hidden' }
  const res = chain(scrubbed, scrubbed)
  assert.equal(res.satisfied, false)
  assert.match(res.reason, /credential_regenerated_after_revocation/)
  assert.equal(sameBaselineCred({ requestHeaders: scrubbed }, { requestHeaders: scrubbed }), false)

  const live = { authorization: 'Bearer pat_live_gen1Qw7Lp2Kx9', cookie: 'sidebar=hidden' }
  const cleanTwin = chain(live, live)
  assert.equal(cleanTwin.satisfied, true, cleanTwin.reason)
})

test('@kernel temporal_revocation (R3-05): two-char masked-run cookie after a readable benign-word cookie still fails closed', () => {
  for (const maskedSid of ['••', '**']) {
    const hdrs = { cookie: `panel=masked; sid=${maskedSid}` }
    const res = chain(hdrs, hdrs)
    assert.equal(res.satisfied, false, maskedSid)
    assert.match(res.reason, /credential_regenerated_after_revocation/, maskedSid)
    assert.equal(
      sameBaselineCred({ requestHeaders: hdrs }, { requestHeaders: hdrs }),
      false,
      maskedSid,
    )
  }

  const live = { cookie: 'panel=masked; sid=sess_live_gen1Qw7Lp2Kx9' }
  const cleanTwin = chain(live, live)
  assert.equal(cleanTwin.satisfied, true, cleanTwin.reason)
})

test('@kernel temporal_revocation (R3-05): embedded vault persona/ZDR placeholders and redacted cookie names beside a benign-word cookie fail closed', () => {
  const cases: Array<Record<string, string>> = [
    { cookie: 'sidebar=hidden; sid=v1.[persona:alice:secret]' },
    { cookie: 'sidebar=hidden; sid=prefix_[persona:redacted]' },
    { cookie: 'sidebar=hidden; sid=v1.[pii:email]' },
    { authorization: 'Bearer v1.[persona:alice:secret]', cookie: 'sidebar=hidden' },
    { cookie: 'sidebar=hidden; [redacted]=1' },
    { cookie: 'sidebar=hidden; sid_[persona:alice:secret]=1' },
  ]
  for (const hdrs of cases) {
    const res = chain(hdrs, hdrs)
    assert.equal(res.satisfied, false, JSON.stringify(hdrs))
    assert.match(res.reason, /credential_regenerated_after_revocation/, JSON.stringify(hdrs))
    assert.equal(
      sameBaselineCred({ requestHeaders: hdrs }, { requestHeaders: hdrs }),
      false,
      JSON.stringify(hdrs),
    )
  }

  const live = { cookie: 'sidebar=hidden; sid=v1.live_gen1Qw7Lp2Kx9' }
  const cleanTwin = chain(live, live)
  assert.equal(cleanTwin.satisfied, true, cleanTwin.reason)
})
