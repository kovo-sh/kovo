/**
 * @kernel DJ6-S1 universal selector custody (`wireSelectorCustody`) and media-agnostic record custody
 * (`ownerRecordHolds`): paired true-positive / clean-twin cases, each asserting its exact verdict or reason code.
 *
 *   - token selector: `?q=ID 7` selects the owner's minted 7 only through the third-tenant differential (a third tenant
 *     refused `?q=ID 7` yet was served `?q=ID 8`); the shared-filter twin (`?category=7`, served to every tenant alike)
 *     is `baseline_id_invalid`;
 *   - HTML record custody: one `<li>` holding the key and the canary is `held`; a child-attach `<li>` bleed (the canary
 *     beside another record's link) and a pagination page (`?page=1` beside a `?page=2` link) are `ambiguous`;
 *   - planes: multipart text fields decode as the `form` plane; a file part is `unmodeled_envelope` (selector
 *     `probe_target_object_mismatch`); a key carried in both the query and the form is `probe_target_object_mismatch`.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { AttestedExchangeRef, AttestedObjectId } from '../src/shared/brands.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { hostTenantHandle } from '../src/server/kernel/support/entity-handle.ts'
import {
  decodeAddressPlanes,
  foldRequestHeaders,
  selectorTokenSlots,
} from '../src/server/kernel/support/object-address-planes.ts'
import { ownerRecordHolds } from '../src/server/kernel/support/object-binding-id-plane.ts'
import {
  wireSelectorCustody,
  type SelectorCustody,
} from '../src/server/kernel/support/object-binding-selector-custody.ts'
import type { BindingExchange } from '../src/server/kernel/support/object-binding-types.ts'

const ORIGIN = 'http://127.0.0.1:4611'
const CANARY = 'kovo_tc_5d2a9e4c7b1f38a6e0c3d8b2f1a7e940'
const HTML = 'text/html; charset=utf-8'
const JSON_CT = 'application/json'
const KEY = '7' as AttestedObjectId

interface Arm {
  readonly who: string | null
  readonly tenant: string
  readonly method: string
  readonly target: string
  readonly status: number
  readonly text: string
  readonly contentType: string
  readonly body?: { readonly contentType: string; readonly text: string }
}

/** One sealed run: the live evidence view over `arms` in host order, plus its binding ledger. */
function seal(arms: readonly Arm[]): {
  view: ReturnType<typeof sealLiveEvidenceView>
  ledger: BindingExchange[]
} {
  const headersOf = (a: Arm): Record<string, string> => ({
    ...(a.who === null ? {} : { authorization: `Bearer ${a.who}-credential` }),
    ...(a.body ? { 'content-type': a.body.contentType } : {}),
  })
  const view = sealLiveEvidenceView(
    arms.map((a, i) => ({
      exchangeId: `k${i}`,
      epoch: { id: 'epoch-dj6-s1' },
      seq: i + 1,
      sent: 100 * i + 1,
      done: 100 * i + 9,
      target: a.target,
      status: a.status,
      responseBody: {
        kind: 'raw_wire' as const,
        text: a.text,
        wireBytes: Buffer.byteLength(a.text),
        declaredBytes: null,
        captureTruncated: false,
      },
      request: {
        origin: ORIGIN,
        method: a.method,
        headers: headersOf(a),
        attestedAuthHeaders: a.who === null ? [] : ['authorization'],
        body: a.body?.text ?? null,
      },
      wire: {
        requestHeaders: Object.entries(headersOf(a)),
        responseHeaders: [['content-type', a.contentType] as const],
      },
    })),
  )
  const ledger: BindingExchange[] = arms.map((a, i) => {
    const ref = view.ref(`k${i}`)
    assert.ok(!('kind' in ref), `k${i} sealed`)
    return {
      ref: ref as AttestedExchangeRef,
      principal: a.who,
      credentialFingerprint: a.who,
      tenant: hostTenantHandle(a.tenant),
      roleTier: { kind: 'host_attested', tier: 'member' } as const,
      origin: ORIGIN,
      generation: 'current' as const,
      responseHeaderValues: [a.contentType],
      request: {
        method: a.method,
        target: a.target,
        headers: foldRequestHeaders(headersOf(a)),
        attestedAuthHeaders: a.who === null ? [] : ['authorization'],
        body: a.body?.text ?? null,
      },
    }
  })
  return { view, ledger }
}

const read = (who: string, tenant: string, target: string, status: number, text: string): Arm => ({
  who,
  tenant,
  method: 'GET',
  target,
  status,
  text,
  contentType: JSON_CT,
})
const MINT: Arm = {
  who: 'owner',
  tenant: 'tenant-a',
  method: 'POST',
  target: '/api/memos',
  status: 201,
  text: '{"memoId":7}',
  contentType: JSON_CT,
  body: { contentType: JSON_CT, text: `{"title":"${CANARY}"}` },
}
const HIT = `{"results":[{"memoId":7,"title":"${CANARY}"}]}`
const EMPTY = '{"results":[]}'

/** The selector custody of the run's last exchange (the probe) over the owner's mint `k0`. */
function custody(arms: readonly Arm[]): SelectorCustody {
  const { view, ledger } = seal(arms)
  return wireSelectorCustody({
    view,
    ledger,
    probe: ledger.at(-1)!,
    owner: 'owner',
    node: KEY,
    provenance: { kind: 'owner_wire_mint', mint: ledger[0]!.ref },
    canary: CANARY,
    effect: { kind: 'read' },
  })
}
const codeOf = (c: SelectorCustody): string => (c.kind === 'bound' ? `bound:${c.spelling}` : c.code)

test('token selector: `?q=ID 7` binds through the third-tenant differential; the shared filter twin never binds', () => {
  const differential = (q: (v: string) => string, open: boolean): readonly Arm[] => [
    MINT,
    read('owner', 'tenant-a', q('7'), 200, HIT),
    read('third', 'tenant-c', q('8'), 200, EMPTY),
    read('third', 'tenant-c', q('7'), open ? 200 : 403, open ? EMPTY : '{"error":"forbidden"}'),
    read('member', 'tenant-b', q('7'), 200, HIT),
  ]
  const token = custody(differential(v => `/api/memos/search?q=ID%20${v}`, false))
  assert.equal(codeOf(token), 'bound:token')
  assert.ok(
    token.kind === 'bound' && token.differential !== null,
    'the refusal is the cited differential',
  )
  // Clean twin: a shared filter answers every tenant alike, so the value is never shown to select a private object.
  const shared = custody(differential(v => `/api/memos/search?category=${v}`, true))
  assert.equal(codeOf(shared), 'baseline_id_invalid')
  // Clean twin: the same differential arms without the third-tenant refusal leave the token unproven.
  const unproven = custody(differential(v => `/api/memos/search?q=ID%20${v}`, true))
  assert.equal(codeOf(unproven), 'baseline_id_invalid')
})

test('token selector: a key embedded twice, or beside a whole slot, is no selector', () => {
  const twice = custody([
    MINT,
    read('member', 'tenant-b', '/api/memos/search?q=7%20and%207', 200, HIT),
  ])
  assert.equal(codeOf(twice), 'probe_target_object_mismatch')
  const both = custody([
    MINT,
    read('member', 'tenant-b', '/api/memos/search?id=7&q=ID%207', 200, HIT),
  ])
  assert.equal(codeOf(both), 'probe_target_object_mismatch')
})

test('selector provenance: the prober never selects through its own mint, nor as the owner', () => {
  const own = custody([
    { ...MINT, who: 'member', tenant: 'tenant-b' },
    read('member', 'tenant-b', '/api/memos/7', 200, HIT),
  ])
  assert.equal(codeOf(own), 'owner_is_probe_principal')
})

const html = (inner: string): string =>
  `<!doctype html><html><head><title>t</title></head><body>${inner}</body></html>`
function holds(target: string, inner: string, key = KEY): string {
  const { view, ledger } = seal([
    {
      who: 'owner',
      tenant: 'tenant-a',
      method: 'GET',
      target,
      status: 200,
      text: html(inner),
      contentType: HTML,
    },
  ])
  return ownerRecordHolds(view, ledger[0]!, key, CANARY, null)
}

test('ownerRecordHolds HTML: one record holds the key and canary; a child-attach bleed is ambiguous', () => {
  assert.equal(holds('/memos/7', `<ul><li><a href="/memos/7">open</a> ${CANARY}</li></ul>`), 'held')
  assert.equal(
    holds(
      '/memos/7',
      `<ul><li><a href="/memos/7">open</a></li><li><a href="/memos/8">x</a> ${CANARY}</li></ul>`,
    ),
    'ambiguous',
  )
  assert.equal(holds('/memos/7', `<p><a href="/memos/7">open</a></p>`), 'absent')
})

test('ownerRecordHolds HTML: a pagination page names another page value and is ambiguous', () => {
  const key = '1' as AttestedObjectId
  assert.equal(
    holds(
      '/memos?page=1',
      `<div><span>page 1</span> ${CANARY} <a href="/memos?page=2">next</a></div>`,
      key,
    ),
    'ambiguous',
  )
  assert.equal(holds('/memos?page=1', `<div><span>page 1</span> ${CANARY}</div>`, key), 'held')
})

test('ownerRecordHolds: the readback must address the key; JSON needs ONE record of key and canary', () => {
  const json = (target: string, text: string): string => {
    const { view, ledger } = seal([read('owner', 'tenant-a', target, 200, text)])
    return ownerRecordHolds(view, ledger[0]!, KEY, CANARY, null)
  }
  assert.equal(json('/api/memos/7', `{"memoId":7,"title":"${CANARY}"}`), 'held')
  assert.equal(json('/api/memos', `{"memoId":7,"title":"${CANARY}"}`), 'ambiguous')
  assert.equal(
    json('/api/memos/7', `[{"memoId":7,"title":"a"},{"memoId":7,"title":"${CANARY}"}]`),
    'ambiguous',
  )
})

const planesOf = (target: string, contentType: string, body: string) =>
  decodeAddressPlanes(
    {
      method: 'POST',
      target,
      headers: foldRequestHeaders({ 'content-type': contentType }),
      attestedAuthHeaders: [],
      body,
    },
    () => false,
  )

test('multipart planes: text fields are form slots; a file part or a repeated name is unmodeled', () => {
  const ct = 'multipart/form-data; boundary=XyZ'
  const part = (head: string, value: string) => `--XyZ\r\n${head}\r\n\r\n${value}\r\n`
  const text = planesOf(
    '/memos/act',
    ct,
    `${part('Content-Disposition: form-data; name="memo_id"', '7')}--XyZ--\r\n`,
  )
  assert.ok(text.kind === 'decoded')
  assert.deepEqual(
    text.slots.map(s => [s.carrier.plane, s.exact]),
    [
      ['path', 'memos'],
      ['path', 'act'],
      ['form', '7'],
    ],
  )
  const file = part('Content-Disposition: form-data; name="memo_id"; filename="a.txt"', '7')
  assert.deepEqual(planesOf('/memos/act', ct, `${file}--XyZ--`), {
    kind: 'undecidable',
    gap: 'unmodeled_envelope',
  })
  const twice = `${part('Content-Disposition: form-data; name="a"', '7')}${part('Content-Disposition: form-data; name="A"', '8')}--XyZ--`
  assert.deepEqual(planesOf('/memos/act', ct, twice), {
    kind: 'undecidable',
    gap: 'unmodeled_envelope',
  })
  const binary = part(
    'Content-Disposition: form-data; name="memo_id"\r\nContent-Type: application/octet-stream',
    '7',
  )
  assert.deepEqual(planesOf('/memos/act', ct, `${binary}--XyZ--`), {
    kind: 'undecidable',
    gap: 'unmodeled_envelope',
  })
})

test('multipart selector: a text field decodes as one whole form slot; a file-part upload is probe_target_object_mismatch', () => {
  const ct = 'multipart/form-data; boundary=XyZ'
  const field = (head: string) => `--XyZ\r\n${head}\r\n\r\n7\r\n--XyZ--\r\n`
  const post = (head: string): Arm => ({
    who: 'member',
    tenant: 'tenant-b',
    method: 'POST',
    target: '/memos/copy',
    status: 200,
    text: HIT,
    contentType: JSON_CT,
    body: { contentType: ct, text: field(head) },
  })
  const upload = custody([
    MINT,
    post('Content-Disposition: form-data; name="memo_id"; filename="m.txt"'),
  ])
  assert.equal(codeOf(upload), 'probe_target_object_mismatch')
  const decoded = planesOf(
    '/memos/copy',
    ct,
    field('Content-Disposition: form-data; name="memo_id"'),
  )
  assert.ok(decoded.kind === 'decoded')
  assert.equal(selectorTokenSlots(decoded, '7').length, 0, 'a whole field value is never a token')
})
