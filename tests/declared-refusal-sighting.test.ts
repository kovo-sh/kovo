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

/** The veto on alice's read of `served` after one anonymous `body`, with one more anonymous `reply` in the graph. */
function vetoBeside(body: object, served: object, reply: RawFactExchangeInput): string | null {
  const exchanges = [read(1, null, `${PATH}?soft=1`, body), read(2, 'alice', PATH, served), reply]
  const v = hasPublicAccessVeto(buildEvidenceFactGraph({ exchanges }), { probeExchangeId: 'x2' })
  return v.ok ? null : v.rejectedBy
}
const META = { meta: { apiVersion: 'v1' } }
const SERVED = { success: true, data: RECORD, ...META }
const hard = (body: object) => ({ ...read(3, null, '/api/admin/users', body), status: 401 })

test('accepted limit: metadata the app repeats at the same place in a 401 keeps the veto', () => {
  const body = { ...REFUSED, data: null, ...META }
  assert.equal(
    vetoBeside(body, SERVED, hard({ error: 'UNAUTHORIZED', ...META })),
    'public_access_veto',
  )
})

test('TP twin: the path the anonymous caller requested is no public sighting', () => {
  const meta = { meta: { path: PATH } }
  assert.equal(vetoOf({ ...REFUSED, ...meta }, undefined, { data: RECORD, ...meta }), null)
})

test('clean twin: a record field beside metadata a 401 repeats keeps the veto', () => {
  const body = { ...REFUSED, data: { plan: RECORD.plan }, ...META }
  assert.equal(
    vetoBeside(body, SERVED, hard({ error: 'UNAUTHORIZED', ...META })),
    'public_access_veto',
  )
})

test('clean twin: a sibling record with the same value on another path proves no envelope', () => {
  const body = { ...REFUSED, data: { plan: RECORD.plan } }
  const sibling = read(3, null, '/api/admin/billing-b', { success: true, data: RECORD })
  assert.equal(vetoBeside(body, SERVED, sibling), 'public_access_veto')
})

test('clean twin: a null slot beside a repeated record field proves no envelope', () => {
  const preview = { preview: { plan: RECORD.plan } }
  const served = { success: true, data: RECORD, ...preview }
  assert.equal(
    vetoOf({ ...REFUSED, data: null, ...preview }, undefined, served),
    'public_access_veto',
  )
})

/** The veto on alice's read of `probe` when a 200 refusal and a 401 at `denied` both leak the same preview of it. */
function vetoOfLeak(probe: string, denied: string, record: object = RECORD): string | null {
  const body = { ...REFUSED, preview: { plan: RECORD.plan } }
  const exchanges = [
    read(1, null, probe, body),
    read(2, 'alice', probe, record),
    { ...read(3, null, denied, body), status: 401 },
  ]
  const v = hasPublicAccessVeto(buildEvidenceFactGraph({ exchanges }), { probeExchangeId: 'x2' })
  return v.ok ? null : v.rejectedBy
}

test('clean twin: a 401 of the same page that leaks the record proves no envelope', () => {
  for (const denied of [
    '/items/1',
    '/items/1?suppress_response_codes=true',
    '/items/1/',
    '/Items/%31',
    '/items/1.json',
    '/items/x/../1',
  ])
    assert.equal(vetoOfLeak('/items/1', denied), 'public_access_veto', denied)
})

test('clean twin: a 401 of another object of the same route that leaks its record proves no envelope', () => {
  for (const [probe, denied] of [
    ['/items/1', '/items/2'],
    ['/items/inv-1001', '/items/inv-1002'],
    ['/orgs/7/items/1', '/orgs/8/items/2'],
    ['/items/1', '/items/latest'],
  ] as const)
    assert.equal(vetoOfLeak(probe, denied), 'public_access_veto', denied)
  const named = { ...RECORD, slug: 'acme' }
  assert.equal(vetoOfLeak('/items/acme', '/items/globex', named), 'public_access_veto')
})

test('accepted limit: a 401 of a different route proves no envelope, whatever ids either path holds', () => {
  for (const denied of ['/users/1', '/users/2', '/users', '/users/1/owners'])
    assert.equal(vetoOfLeak('/items/1', denied), 'public_access_veto', denied)
})

// @fixes pmr-5804190fe34d
test('clean twin: a 401 of another tenant whose slug no body echoes proves no envelope', () => {
  for (const [probe, denied] of [
    ['/orgs/acme/billing', '/orgs/globex/billing'],
    ['/billing/acme', '/billing/globex'],
    ['/acme/billing', '/globex/billing'],
  ] as const)
    assert.equal(vetoOfLeak(probe, denied), 'public_access_veto', denied)
})

test('clean twin: a 401 below, above or at an alias of the page may show the same record', () => {
  for (const denied of ['/items/1/owners', '/items', '/v1/items/1'])
    assert.equal(vetoOfLeak('/items/1', denied), 'public_access_veto', denied)
})

test('clean twin: a 401 of another object whose dotted name the probe was served proves no envelope', () => {
  for (const [probe, denied, name] of [
    ['/sites/acme.com', '/sites/globex.com', 'acme.com'],
    ['/sites/acme.com.json', '/sites/globex.com.json', 'acme.com'],
    ['/members/ann@acme.test', '/members/bob@acme.test', 'ann@acme.test'],
  ] as const)
    assert.equal(vetoOfLeak(probe, denied, { ...RECORD, name }), 'public_access_veto', denied)
})

test('clean twin: a 403 of a signed-in caller may show their own record, so it proves no envelope', () => {
  const body = { ...REFUSED, org: { plan: RECORD.plan } }
  const own = { success: true, data: RECORD, org: { plan: RECORD.plan } }
  for (const who of ['alice', 'bob']) {
    const forbidden = { ...read(3, who, '/api/admin/users', body), status: 403 }
    assert.equal(vetoBeside(body, own, forbidden), 'public_access_veto', who)
  }
})
