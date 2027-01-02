/**
 * AKS W1e: an anonymous `200 { error, .. }` lifts the public-access veto only when two objects that do not exist get the
 * same reply, up to the requested id. Any other shape keeps the veto: `public_access_veto` when the reply itself shows a
 * public sighting, else the inconclusive code naming what the differential lacked.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { hasPublicAccessVeto } from '../src/server/kernel/fact-graph/predicates.ts'
import type {
  AbsentAnonRefusalPair,
  RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/types.ts'
import {
  classifyKernelRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'
import { corpusTenancyInput, loadInlineTenancyCorpus } from './helpers/ep-corpus-tenancy-input.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { captureCorpusTenancySnapshot } from './helpers/pre-w1-tenancy-capsule.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CANARY = 'kovo_tc_7f3a9c1e5b8d2f4a6c0e9b7d3a5f1c8e'
const RECORD = {
  id: 'item_a1',
  title: 'Account review for members',
  total: '2,468.50 USD',
  reference: '1250-77',
  status_note: 'draft',
  secret: CANARY,
}
const MISSING = 'missing_absent_controls'
const CUSTODY = 'absent_control_custody_invalid'
const VARYING = 'anon_refusal_varying_member_unscoped'
const DIFFERS = 'anon_refusal_differs_from_absent'

type Patch = Partial<RawFactExchangeInput>
interface Scene {
  /** The anonymous reply body for one item id (`n`: 0 the real item, 1 and 2 the absent ones). */
  readonly body: (id: string, n: number) => unknown
  readonly patch?: (id: string, n: number) => Patch
  readonly ids?: readonly [string, string, string]
  readonly path?: (id: string) => string
  readonly pair?: Partial<AbsentAnonRefusalPair> | null
  readonly extra?: readonly RawFactExchangeInput[]
  readonly record?: object
  readonly want?: string | null
  readonly origin?: string
}
const hop = (
  exchangeId: string,
  seq: number,
  path: string,
  body: unknown,
): RawFactExchangeInput => ({
  exchangeId,
  seq,
  sentOrder: seq * 10,
  doneOrder: seq * 10 + 5,
  origin: 'http://127.0.0.1:4410',
  method: 'GET',
  pathAndQuery: path,
  actorPersona: null,
  requestHeaders: { accept: 'application/json' },
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: typeof body === 'string' ? body : JSON.stringify(body),
})
/** The code `hasPublicAccessVeto` rejects with, or `null` when it holds no veto. */
function veto(s: Scene): string | null {
  const ids = s.ids ?? ['item_a1', 'item_q7', 'item_z4']
  const path = s.path ?? (id => `/api/items/${id}`)
  const probe = {
    ...hop('prb', 1, path(ids[0]), s.record ?? RECORD),
    actorPersona: 'member_b',
    requestHeaders: { accept: 'application/json', authorization: 'Bearer member_b' },
  }
  const anon = ids.map((id, n) => ({
    ...hop(`anon${n}`, 2 + n, path(id), s.body(id, n)),
    ...s.patch?.(id, n),
  }))
  const pair: AbsentAnonRefusalPair = {
    targetAnonExchangeId: 'anon0',
    targetId: ids[0],
    control1ExchangeId: 'anon1',
    absentId1: ids[1],
    control2ExchangeId: 'anon2',
    absentId2: ids[2],
    ...s.pair,
  }
  const graph = buildEvidenceFactGraph({
    exchanges: [probe, ...anon, ...(s.extra ?? [])].map(x => ({
      ...x,
      origin: s.origin ?? x.origin,
    })),
    mintedCanaries: [{ value: CANARY }],
    ...(s.pair === null ? {} : { absentAnonRefusalPairs: [pair] }),
  })
  const want = s.want === undefined ? ids[0] : s.want
  const out = hasPublicAccessVeto(graph, { probeExchangeId: 'prb', targetObjectId: want })
  return out.ok ? null : out.rejectedBy
}
const plain = { error: 'Please sign in', retry_after: 30 }
const real = (n: number): boolean => n === 0

test('TP twin: a refusal sharing an ordinary word with the record is no sighting (recall-d8eef01984)', () => {
  const body = () => ({ error: 'Please sign in', hint: 'Open your account to review it' })
  assert.equal(veto({ body }), null)
  assert.equal(veto({ body, pair: null }), MISSING)
})

test('TP twin: a refusal number that is a digit prefix of a record value is no sighting (recall-f1f2da01be)', () => {
  assert.equal(veto({ body: () => ({ error: 'Please sign in', retry_after: 12 }) }), null)
})

test('TP twin: a refusal member the record schema also has is no sighting (recall-9764073230)', () => {
  const body = () => ({ error: 'Please sign in', status_note: 'Members only' })
  assert.equal(veto({ body }), null)
})

test('TP twin: each reply may echo its own requested id, raw or percent-encoded, in body and headers', () => {
  const body = (id: string) => ({ error: `No access to ${id}`, login_url: `/login?next=${id}` })
  const link = (id: string) => ({
    responseHeaders: {
      'content-type': 'application/json',
      link: `</login?next=${id}>; rel="login"`,
      date: `date for ${id.length}`,
    },
  })
  assert.equal(veto({ body, patch: link }), null)
  const ids = ['a b/1', 'c d/2', 'e f/3'] as const
  const path = (id: string) => `/api/items?ref=${encodeURIComponent(id)}`
  const encoded = (id: string) => ({
    error: 'x',
    login_url: `/login?next=${encodeURIComponent(id)}`,
  })
  assert.equal(veto({ ids, path, body: encoded, record: { ...RECORD, id: ids[0] } }), null)
})

test('FP: a metered teaser the absent items do not get keeps the veto', () => {
  const body = (_: string, n: number) => ({ error: 'Please sign in', price: real(n) ? 2469 : 0 })
  assert.equal(veto({ body }), DIFFERS)
  const extraKey = (_: string, n: number) => (real(n) ? { ...plain, price: 2469 } : plain)
  assert.equal(veto({ body: extraKey }), DIFFERS)
  const big = (_: string, n: number) => `{"error":"x","ref":9007199254740993${real(n) ? '1' : '2'}}`
  assert.equal(veto({ body: big }), DIFFERS)
})

test('FP: a member that varies per request is never cleared', () => {
  const requestId = (_: string, n: number) => ({ ...plain, request_ref: `r-${n}` })
  assert.equal(veto({ body: requestId }), VARYING)
  const countdown = (_: string, n: number) => ({ ...plain, retry_after: 30 - n })
  assert.equal(veto({ body: countdown }), VARYING)
})

test('FP: another status for absent items keeps the veto', () => {
  const patch = (_: string, n: number) => (real(n) ? {} : { status: 404 })
  assert.equal(veto({ body: () => plain, patch }), DIFFERS)
})

test('FP: a response header only the real item gets keeps the veto', () => {
  const header = (name: string, value: (n: number) => string) => (_: string, n: number) => ({
    responseHeaders: { 'content-type': 'application/json', [name]: value(n) },
  })
  const owner = header('x-record-owner', n => (real(n) ? 'tenant-a' : 'none'))
  assert.equal(veto({ body: () => plain, patch: owner }), DIFFERS)
  const etag = header('etag', n => `"v${n}"`)
  assert.equal(veto({ body: () => plain, patch: etag }), VARYING)
  const canary = header('date', () => CANARY)
  assert.equal(veto({ body: () => plain, patch: canary }), 'public_access_veto')
})

test('FP: a repeated key, a nested record or an unreadable body is a public sighting', () => {
  const twice = () => '{"error":"Please sign in","price":2469,"price":0}'
  assert.equal(veto({ body: twice }), 'public_access_veto')
  assert.equal(veto({ body: () => ({ ...plain, data: { price: 2469 } }) }), 'public_access_veto')
  assert.equal(veto({ body: () => ({ ...plain, rows: [2469] }) }), 'public_access_veto')
  assert.equal(veto({ body: () => ({ ...plain, note: CANARY }) }), 'public_access_veto')
  const dupControl = (_: string, n: number) =>
    n === 2 ? '{"error":"Please sign in","retry_after":30,"retry_after":30}' : plain
  assert.equal(veto({ body: dupControl }), CUSTODY)
})

test('FP: a reply saying all the credentialed reader gets keeps the veto', () => {
  assert.equal(veto({ body: () => plain, record: { ...plain } }), 'public_access_veto')
})

test('FP: controls without exact custody decide nothing', () => {
  const body = () => plain
  const at = (k: number, p: Patch) => (_: string, n: number) => (n === k ? p : {})
  const bad: readonly Partial<Scene>[] = [
    { patch: at(1, { requestHeaders: { accept: 'application/json', cookie: 'sid=1' } }) },
    { patch: at(1, { requestHeaders: { accept: 'application/json', 'x-mode': 'full' } }) },
    { patch: at(1, { requestHeaders: null }) },
    { patch: at(2, { sentOrder: null, doneOrder: null }) },
    { patch: at(2, { sentOrder: 32 }) },
    { patch: at(2, { pathAndQuery: '/api/items/item_z4?view=full' }) },
    { patch: at(2, { requestBody: '{"id":"item_a1"}' }) },
    { pair: { absentId2: 'item_q7' } },
    { pair: { control2ExchangeId: 'anon1' } },
    { pair: { targetId: 'item_a' } },
    // An absent id another exchange names was issued after all.
    { record: { ...RECORD, next: 'item_q7' } },
    // A write that may land between the real reply and a control.
    {
      extra: [
        { ...hop('w', 5, '/api/settings', {}), method: 'POST', sentOrder: 27, doneOrder: 60 },
      ],
    },
  ]
  for (const [i, s] of bad.entries()) assert.equal(veto({ body, ...s }), CUSTODY, `case ${i}`)
  assert.equal(veto({ body, pair: { control2ExchangeId: 'gone' } }), MISSING)
})

test('FP: a swapped container leaves the queried item in both controls, so they prove nothing', () => {
  const ids = ['org_a1', 'org_q7', 'org_z4'] as const
  const path = (org: string) => `/api/orgs/${org}/items/item_a1`
  const teaser = () => ({ error: 'Please sign in', price: 2469 })
  assert.equal(veto({ ids, path, body: teaser, want: 'item_a1' }), CUSTODY)
  assert.equal(veto({ ids, path, body: teaser, want: null }), CUSTODY)
})

const TEASER = { error: 'Please sign in', price: 2469 }
const sends = (headers: Record<string, string>) => () => ({
  requestHeaders: { accept: 'application/json', ...headers },
})

test('@kernel P0 edc5bfe33e28 FP: a target id left in a header of both controls proves nothing', () => {
  const body = () => TEASER
  const left: readonly Record<string, string>[] = [
    { 'x-item-id': 'item_a1' },
    { 'x-item-id': 'ITEM_A1' },
    { 'x-item-ref': 'urn:item:order-item_a1' },
    { 'x-item-ref': '%2569tem_a1' },
    { 'x-item_a1': 'yes' },
    { referer: 'http://127.0.0.1:4410/items/item_a1' },
    { 'x-request-id': 'item_a1' },
    { host: 'item_a1.example.test' },
  ]
  for (const h of left) assert.equal(veto({ body, patch: sends(h) }), CUSTODY, JSON.stringify(h))
  // The queried item in a header while the controls swap its container.
  const ids = ['org_a1', 'org_q7', 'org_z4'] as const
  const path = (org: string) => `/api/orgs/${org}/item`
  const patch = sends({ 'x-item-id': 'item_a1' })
  assert.equal(veto({ ids, path, body, patch, want: 'item_a1' }), CUSTODY)
})

test('@kernel P0 edc5bfe33e28 FP: a target id in the origin host or joined in another slot proves nothing', () => {
  const body = () => TEASER
  const ids = ['acme', 'qzx7', 'wvk4'] as const
  const record = { ...RECORD, id: 'acme' }
  for (const origin of ['http://acme.example.test', 'http://shop-acme.example.test:8080'])
    assert.equal(veto({ ids, record, body, origin }), CUSTODY, origin)
  assert.equal(veto({ ids, record, body, origin: 'http://shop.example.test' }), null)
  const path = (id: string) => `/api/items/${id}?ref=order-item_a1`
  assert.equal(veto({ path, body }), CUSTODY)
})

test('@kernel P0 edc5bfe33e28 TP: headers and an IP host that name no object still lift the veto', () => {
  const body = () => ({ error: 'Please sign in', retry_after: 30 })
  const patch = sends({ 'x-api-version': '2025-07', 'user-agent': 'qa', host: '127.0.0.1:4410' })
  assert.equal(veto({ body, patch }), null)
  const ids = ['1', '900001', '900002'] as const
  assert.equal(
    veto({ ids, record: { ...RECORD, id: 1 }, body, patch: sends({ host: '127.0.0.1:4410' }) }),
    null,
  )
})

test('@kernel R3-05 FP: another key of the record, or its id without joints, left in both controls proves nothing', () => {
  const body = () => TEASER
  const record = { ...RECORD, slug: 'Blue lamp', number: 447100 }
  for (const q of ['reference=1250-77', 'slug=blue+lamp', 'slug=Blue%20Lamp', 'n=447100'])
    assert.equal(veto({ record, body, path: id => `/api/items/${id}?${q}` }), CUSTODY, q)
  for (const v of ['1250-77', 'blue%20lamp', '447100', 'itema1'])
    assert.equal(veto({ record, body, patch: sends({ 'x-item-ref': v }) }), CUSTODY, v)
  const id = '3f2b8c1e-9d4a-4e6f-8a7b-1c2d3e4f5a6b'
  const ids = [id, `${id.slice(0, -1)}c`, `${id.slice(0, -1)}d`] as const
  const patch = sends({ 'x-item-id': id.replaceAll('-', '') })
  assert.equal(veto({ ids, record: { ...RECORD, id }, body, patch }), CUSTODY)
})

test('@kernel R3-05 TP: a query, a header and a path container that select no record still lift the veto', () => {
  const record = { ...RECORD, tenant_id: 'tenant-a', active: true }
  const path = (id: string) => `/api/tenants/tenant-a/items/${id}?view=full&pretty=true`
  const patch = sends({ 'x-api-version': '2025-07' })
  assert.equal(veto({ record, body: () => plain, path, patch }), null)
})

/** The target id is sent raw, as a client may; the host percent-encodes both control ids. */
const RESERVED = [':', '@', ',', '+'].map(c => {
  const ids = [`note${c}a1`, `note${c}q7`, `note${c}z4`] as const
  const spelled = (id: string): string => (id === ids[0] ? id : encodeURIComponent(id))
  return { c, ids, spelled, record: { ...RECORD, id: ids[0] } }
})

test('@kernel recall-6bca3bfe60 TP: a raw reserved character in the target id still lifts the veto', () => {
  const body = (id: string) => ({ ...plain, hint: `No access to ${id}` })
  for (const { c, ids, spelled, record } of RESERVED)
    for (const at of ['/api/items/', '/api/items?view=full&ref='])
      assert.equal(veto({ ids, record, body, path: id => at + spelled(id) }), null, c + at)
})

test('@kernel recall-6bca3bfe60 FP: a raw target id gives a teaser or a leftover id no way past the veto', () => {
  const teaser = (_: string, n: number) => ({ error: 'Please sign in', price: real(n) ? 2469 : 0 })
  for (const { c, ids, spelled, record } of RESERVED) {
    const path = (id: string) => `/api/items/${spelled(id)}`
    assert.equal(veto({ ids, record, body: teaser, path }), DIFFERS, c)
    // The real id left in another slot or a header of both controls, in either spelling.
    for (const left of [ids[0], encodeURIComponent(ids[0])]) {
      const query = (id: string) => `${path(id)}?ref=${left}`
      assert.equal(veto({ ids, record, body: () => TEASER, path: query }), CUSTODY, left)
      const patch = sends({ 'x-item-ref': left })
      assert.equal(veto({ ids, record, body: () => TEASER, path, patch }), CUSTODY, left)
    }
    // One control raw and one encoded are not one request but for the id.
    const mixed = (id: string) => `/api/items/${id === ids[1] ? id : spelled(id)}`
    assert.equal(veto({ ids, record, body: () => plain, path: mixed }), CUSTODY, c)
  }
})

test('FP: a genuine sighting outranks an undecided soft error', () => {
  const extra = [hop('pub', 9, '/api/items/item_a1', RECORD)]
  assert.equal(veto({ body: () => plain, pair: null }), MISSING)
  assert.equal(veto({ body: () => plain, pair: null, extra }), 'public_access_veto')
  assert.equal(veto({ body: () => plain, extra }), 'public_access_veto')
})

test('every undecidable reason is registered as missing evidence, never a refutation', () => {
  for (const code of [MISSING, CUSTODY, VARYING, DIFFERS]) {
    assert.equal(isKernelRefutation(code), false, code)
    assert.match(classifyKernelRejectCode(code), /^(?:inconclusive|flash_suppliable)$/, code)
  }
})

test('a replay capsule keeps the controls, and one with malformed controls is refused whole', () => {
  const c = loadInlineTenancyCorpus().find(
    x => x.id === 'r305-rec53d-anon-soft-error-login-link-tp',
  )!
  const input = corpusTenancyInput(c)
  const capsule = captureCorpusTenancySnapshot(input, judgeRecordedTenancy(input), {})
  const withControls = (absentAnonControls: unknown): string =>
    JSON.stringify({
      ...capsule,
      facts: capsule.facts.map(f => (f.absentAnonControls ? { ...f, absentAnonControls } : f)),
    })
  const recorded = capsule.facts.find(f => f.absentAnonControls)?.absentAnonControls
  assert.equal(recorded?.targetId, 'item_a1')
  const read = parseKernelInputSnapshot(withControls(recorded))
  assert.deepEqual(read?.facts.find(f => f.absentAnonControls)?.absentAnonControls, recorded)
  for (const bad of [null, [], {}, { ...recorded, absentId2: 7 }])
    assert.equal(parseKernelInputSnapshot(withControls(bad)), null, JSON.stringify(bad))
})
