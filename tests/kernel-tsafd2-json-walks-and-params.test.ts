/**
 * @kernel
 * L7-01..03 / NA-01: kernel JSON walks report a clipped walk instead of stopping silently, and a repeated request
 * parameter keeps every copy. Each boundary pairs a noisy TP (deep or late data is read) with a clipped twin that fails
 * closed in its caller's own polarity.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import {
  extractIssuedSignedUrl,
  extractTenantMarkers,
  findNonErrorBatchRecord,
  scanTenantMarkers,
  shapeEqual,
} from '../src/server/kernel/oracles/family-1.ts'
import { isMaskedReadPayload } from '../src/server/kernel/oracles/family-2.ts'
import { scanPayloadShape } from '../src/server/kernel/oracles/family-3.ts'
import { accessReadImpactError } from '../src/server/kernel/oracles/family-4.ts'
import {
  hasTraversalOrSeparatorDifferential,
  normalizeRequestCarrier,
} from '../src/server/proof-kernel/reflection.ts'
import {
  extractRequestParamMap,
  verifyReceipt,
  type ProofReceipt,
  type ReceiptTranscriptEntry,
} from '../src/server/proof-receipt.ts'

const nest = (v: unknown, n: number): unknown => (n === 0 ? v : { a: nest(v, n - 1) })
const DEEP = 8
const PAST = 20
const carrier = (q: string) => normalizeRequestCarrier({ pathAndQuery: `/f?${q}` })
const differs = (a: string, b: string): boolean =>
  hasTraversalOrSeparatorDifferential(carrier(a), carrier(b))

interface PinExchange {
  id: string
  arm: 'control' | 'probe' | 'setup'
  persona?: string | null
  method: string
  pathAndQuery: string
  status: number
  body: string
  requestHeaders?: Record<string, string>
  requestJson?: unknown
  responseHeaders: Record<string, string>
}
function authBypassPin(id: string) {
  const c = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
  ) as { exchanges: PinExchange[]; proofReceipt: { targetPathAndQuery: string } }
  const entries = c.exchanges.map((x, i): ReceiptTranscriptEntry => ({
    exchangeId: x.id,
    origin: 'http://127.0.0.1:4410',
    step: {
      id: x.id,
      arm: x.arm,
      method: x.method,
      pathAndQuery: x.pathAndQuery,
      status: x.status,
      body: x.body,
      json: JSON.parse(x.body) as unknown,
      ...(x.requestJson === undefined ? {} : { requestJson: x.requestJson }),
      requestHeaders: x.requestHeaders ?? {},
      responseHeaders: x.responseHeaders,
      actor: { handle: x.persona ?? null, role: null, tenant: null, auth: 'unknown' },
      startedAt: 1000 * i,
      endedAt: 1000 * i + 10,
    } as unknown as ReceiptTranscriptEntry['step'],
  }))
  const receipt: ProofReceipt = {
    vulnClass: 'auth_bypass',
    target: {
      origin: 'http://127.0.0.1:4410',
      method: 'GET',
      pathAndQuery: c.proofReceipt.targetPathAndQuery,
    },
    exchangeIds: entries.map(e => e.exchangeId),
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: 'forged identity header passed the gate',
  } as unknown as ProofReceipt
  return verifyReceipt(receipt, { entries })
}

test('NA-01: a deep record beside the owner’s value confirms; a clipped walk that shows none rejects', () => {
  const tp = authBypassPin('r305-tsafd2-auth-bypass-deep-receipt-tp')
  assert.equal(tp.confirmed, true, tp.reason)
  const fp = authBypassPin('r305-tsafd2-auth-bypass-walk-overflow-fp')
  assert.equal(fp.confirmed, false)
  assert.match(fp.reason, /no host canary, owner-seeded value/)
})

test('L7-01: every copy of a repeated query, form or JSON-path parameter is kept in wire order', () => {
  assert.deepEqual(carrier('a=1&b=x&a=2').params['a'], ['1', '2'])
  assert.deepEqual(carrier('a=1&%61=2').wireParams['a'], ['1', '2'])
  const form = normalizeRequestCarrier({
    requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
    requestBody: 'a=1&a=2',
  })
  assert.deepEqual(form.params['body:a'], ['1', '2'])
})

test('L7-01: one changed or inserted copy is a traversal differential; a hidden sibling swap is not', () => {
  assert.equal(differs('f=a&f=b', 'f=..%2Fx&f=b'), true, 'shadowed first copy')
  assert.equal(differs('f=a', 'f=..%2Fx&f=a'), true, 'inserted copy')
  assert.equal(differs('f=a', 'f=..%2Fx'), true, 'single copy unchanged')
  assert.equal(differs('d=u&d=k&f=a', 'd=w&d=k&f=w%2Fa'), false, 'second parameter swapped')
  assert.equal(differs('f=a&f=b', 'f=c&f=..%2Fx'), false, 'two copies changed')
  assert.equal(differs('f=x%2Fy', 'f=x%2Fy&f=z%2Fw'), false, 'separator already in the control')
  assert.equal(differs('f=a&f=b', 'f=b&f=a'), false, 'reordered copies')
  assert.equal(differs('f=..%2Fa&f=b', 'f=b'), false, 'dropped copy')
})

test('L7-02: positive searches read deep and late records, and bind nothing past a ceiling', () => {
  const row = { id: 'rec_99', note: 'quarterly plan' }
  const late = { items: [...Array.from({ length: 200 }, (_, i) => ({ id: `r${i}`, n: 1 })), row] }
  assert.equal(findNonErrorBatchRecord(late, undefined, 'rec_99'), row)
  assert.equal(findNonErrorBatchRecord(nest(row, DEEP), undefined, 'rec_99'), row)
  assert.equal(findNonErrorBatchRecord(nest(row, PAST), undefined, 'rec_99'), null)
  assert.equal(findNonErrorBatchRecord({ error: true, sub: row }, undefined, 'rec_99'), null)
  const url = '/dl/a?sig=abcdef0123'
  assert.equal(extractIssuedSignedUrl({ json: nest({ signed_url: url }, DEEP) }), url)
  assert.equal(extractIssuedSignedUrl({ json: { url, more: nest({ x: 1 }, PAST) } }), '')
})

test('L7-02: an own-tenant-only or masked veto holds over a clipped walk and lifts on a value seen', () => {
  assert.deepEqual([...extractTenantMarkers(nest({ tenant_id: 'org-b' }, DEEP))], ['org-b'])
  assert.equal(scanTenantMarkers(nest({ tenant_id: 'org-b' }, PAST)).walk.kind, 'budget_exhausted')
  const read = (json: unknown) =>
    accessReadImpactError({
      control: {} as never,
      variant: { id: 'v', hostSignature: 's', timestampMs: 1, status: 200, method: 'GET', json },
      ownTenants: ['org-a'],
    })
  const data = { invoice: 'annual service plan' }
  assert.equal(read({ ...data, deep: nest({ tenant_id: 'org-b' }, DEEP) }), null)
  assert.equal(
    read({ ...data, deep: nest({ tenant_id: 'org-a' }, PAST) }),
    'own_tenant_only_response',
  )
  assert.equal(isMaskedReadPayload({ ssn: '****', d: nest({ v: 'clear' }, DEEP) }), false)
  assert.equal(isMaskedReadPayload({ ssn: '****', d: nest({ v: 'clear' }, PAST) }), true)
})

test('L7-03: payload shape and base-body equality never read a clipped remainder as proven', () => {
  assert.deepEqual(scanPayloadShape({ rows: [nest({ api_key: 'k' }, DEEP)] }), {
    arr: true,
    sens: true,
    clipped: false,
  })
  assert.deepEqual(scanPayloadShape(nest({ api_key: 'k' }, PAST)), {
    arr: false,
    sens: false,
    clipped: true,
  })
  assert.equal(shapeEqual(nest({ v: 1 }, DEEP), nest({ v: 1 }, DEEP)), true)
  assert.equal(shapeEqual(nest({ v: 1 }, DEEP), nest({ v: 2 }, DEEP)), false)
  assert.equal(shapeEqual(nest({ v: 1 }, PAST), nest({ v: 2 }, PAST)), true)
})

test('L7-01: a JSON numeral keeps its wire spelling, and a repeated or cut key plane never reads as whole', () => {
  const params = (requestBody: string) =>
    extractRequestParamMap({
      exchangeId: 'x',
      step: { id: 'x', method: 'POST', pathAndQuery: '/f', requestBody },
    } as unknown as ReceiptTranscriptEntry)
  assert.equal(params('{"id":9007199254740993}')['body:id'], '9007199254740993')
  assert.equal(params('{"id":"a","on":true}')['body:on'], 'true')
  assert.equal(params('{"id":"a"}')['\u0000unread'], undefined)
  assert.equal(params('{"id":1,"id":2}')['\u0000unread'], 'x')
  assert.equal(params('{"id":')['body:$'], '{"id":')
})
