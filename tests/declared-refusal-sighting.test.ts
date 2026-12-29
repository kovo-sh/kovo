// @kernel @fixes recall-fa4600a30f
/**
 * The public-access veto over an anonymous HTTP 200 that declares its own failure: only a member beside the
 * error that repeats, name and value, a scalar the probe was served shows the record is public.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { declaredRefusalSightings } from '../src/server/kernel/fact-graph/declared-refusal-sighting.ts'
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
function vetoOf(
  body: object,
  path = `${PATH}?soft=1`,
  record: object = RECORD,
  targetObjectId: string | null = null,
): string | null {
  const exchanges = [read(1, null, path, body), read(2, 'alice', PATH, record)]
  const v = hasPublicAccessVeto(buildEvidenceFactGraph({ exchanges }), {
    probeExchangeId: 'x2',
    ...(targetObjectId === null ? {} : { targetObjectId }),
  })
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

test('clean twin: a declared refusal that spreads the record flat at its root keeps the veto', () => {
  for (const flat of [RECORD, { plan: RECORD.plan, asOf: '2026-12-28T10:00:00Z' }])
    assert.equal(vetoOf({ ...REFUSED, ...flat }), 'public_access_veto', JSON.stringify(flat))
})

test('TP twin: a root scalar the envelope grammar names describes the reply, repeated or not', () => {
  const envelope = { status: 200, path: PATH, message: 'done' }
  assert.equal(vetoOf({ ...REFUSED, ...envelope }, undefined, { ...envelope, data: RECORD }), null)
  assert.equal(vetoOf({ ...REFUSED, retryAfter: RECORD.seats }), null)
})

test('fail closed: a declared refusal past the walk ceiling may name the target on any route', () => {
  let deep: object = { leaf: 'z' }
  for (let i = 0; i < 20; i += 1) deep = { n: deep }
  const over = (body: object) => vetoOf(body, '/api/other', RECORD, 'inv_8812')
  assert.equal(over({ ...REFUSED, x: deep }), 'public_access_veto')
  assert.equal(over({ ...REFUSED, x: { leaf: 'z' } }), null)
})

test('TP twin: fresh root metadata beside a declared refusal yields no sighting at all', () => {
  const sightings = (body: object) => {
    const exchanges = [read(1, null, PATH, body), read(2, 'alice', PATH, RECORD)]
    const graph = buildEvidenceFactGraph({ exchanges })
    return declaredRefusalSightings(graph, graph.exchangesById.get('x2')!, () => true).length
  }
  assert.equal(sightings({ ...REFUSED, version: 'v1', retryAfter: 30 }), 0)
  assert.equal(sightings({ ...REFUSED, ...RECORD }), 1)
})
