// @kernel @fixes recall-fa4600a30f
/**
 * The public-access veto over an anonymous HTTP 200 that declares its own failure: only an object or list beside the
 * error that repeats, member name and value, a scalar the probe was served shows the record is public.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { hasPublicAccessVeto } from '../src/server/kernel/fact-graph/predicates.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

const RECORD = { plan: 'enterprise', seats: 40, contact: 'finance desk' }
const REFUSED = { success: false, error: 'UNAUTHORIZED' }
const PATH = '/api/admin/billing'

function read(seq: number, who: string | null, path: string, body: object): RawFactExchangeInput {
  return {
    exchangeId: `x${seq}`,
    seq,
    origin: 'http://127.0.0.1:4412',
    method: 'GET',
    pathAndQuery: path,
    actorPersona: who,
    tenant: who === null ? null : 'org-a',
    status: 200,
    requestHeaders: who === null ? {} : { cookie: `sid=${who}` },
    attestedAuthHeaders: who === null ? [] : ['cookie'],
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(body),
    responseJson: body,
  }
}
/** The veto on alice's read of the record after one anonymous reply `body` at `path`. */
function vetoOf(body: object, path = `${PATH}?soft=1`): string | null {
  const exchanges = [read(1, null, path, body), read(2, 'alice', PATH, RECORD)]
  const v = hasPublicAccessVeto(buildEvidenceFactGraph({ exchanges }), { probeExchangeId: 'x2' })
  return v.ok ? null : v.rejectedBy
}

test('TP twin: a declared refusal that repeats nothing of the record is no public sighting', () => {
  const meta = { version: 'v1', requestId: 'r-1', timestamp: '2026-12-28T10:00:00Z' }
  assert.equal(vetoOf(REFUSED), null)
  assert.equal(vetoOf({ ...REFUSED, meta }), null)
  assert.equal(vetoOf({ ...REFUSED, limits: { perMinute: RECORD.seats } }), null)
})

test('TP twin: a value repeated only in the error object, or on another route, is no public sighting', () => {
  const error = { code: 'UNAUTHORIZED', plan: RECORD.plan }
  assert.equal(vetoOf({ success: false, error }), null)
  assert.equal(vetoOf({ ...REFUSED, offer: { plan: RECORD.plan } }, '/api/pricing'), null)
})

test('clean twin: a declared refusal that holds the record, whole or in part, keeps the veto', () => {
  for (const beside of [
    { billing: RECORD },
    { page: { rows: [RECORD] } },
    { preview: { plan: RECORD.plan, asOf: '2026-12-28T10:00:00Z' } },
  ])
    assert.equal(vetoOf({ ...REFUSED, ...beside }), 'public_access_veto', JSON.stringify(beside))
})
