/**
 * SV05-HTML-STORE-READBACK (`write_only_shared_store_alt_route` over `text/html` readbacks): every
 * `tests/parity/corpus/rtd-html-store-*.json` clean-twin pin is auto-discovered and replayed through
 * `evaluateSameTenantRefusedThenDone` (an Inertia-style embedded-JSON page and a plain SSR table confirm; each page
 * twin rejects with its own code), plus the structured-reading codec (`storeJsonOf`) and the page-store mode gate.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateSameTenantRefusedThenDone,
  type RefusedThenDoneInput,
} from '../src/server/kernel/oracles/same-tenant-refused-then-done.ts'
import { sealFactCustodyView } from '../src/server/kernel/support/scoped-capability-lattice.ts'
import { isPageStore, storeJsonOf } from '../src/server/kernel/support/html-store-readback.ts'
import {
  markerReadbackOutcome,
  markerReading,
} from '../src/server/kernel/support/rbac-markup-readback.ts'

const CORPUS = new URL('./parity/corpus/', import.meta.url)
const SIGNATURES = new URL('./parity/pin-signatures/', import.meta.url)
const PREFIX = 'rtd-html-store-'

interface PinCase {
  readonly id: string
  readonly side: 'fp'
  readonly expected: { readonly confirmed: false }
  readonly covers: { readonly files: readonly string[] }
  readonly refusedThenDonePins: readonly {
    readonly id: string
    readonly side: 'fp' | 'tp'
    readonly expectedRejectedBy: string | null
    readonly input: RefusedThenDoneInput
  }[]
}
const caseIds = readdirSync(CORPUS)
  .filter(f => f.startsWith(PREFIX) && f.endsWith('.json'))
  .map(f => f.slice(0, -'.json'.length))
  .sort()
const loadCase = (id: string): PinCase =>
  JSON.parse(readFileSync(new URL(`${id}.json`, CORPUS), 'utf8')) as PinCase

describe('write_only_shared_store_alt_route HTML readback: clean-twin corpus pins', () => {
  test('at least one pin is discovered', () => assert.ok(caseIds.length >= 1))
  for (const id of caseIds) {
    test(id, () => {
      const c = loadCase(id)
      assert.equal(c.id, id)
      assert.equal(c.side, 'fp')
      assert.equal(c.expected.confirmed, false)
      assert.ok(c.covers.files.includes('src/server/kernel/support/html-store-readback.ts'))
      const sig = JSON.parse(readFileSync(new URL(`${id}.json`, SIGNATURES), 'utf8')) as {
        id: string
      }
      assert.equal(sig.id, id)
      assert.ok(
        c.refusedThenDonePins.some(p => p.side === 'tp'),
        'keeps a confirming clean twin',
      )
      assert.ok(c.refusedThenDonePins.some(p => p.side === 'fp'))
      for (const p of c.refusedThenDonePins) {
        assert.equal(p.input.effect.kind, 'write_only_shared_store_alt_route', p.id)
        const v = evaluateSameTenantRefusedThenDone(p.input)
        assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.reason}`)
        assert.equal(v.rejectedBy, p.expectedRejectedBy, p.id)
      }
    })
  }
})

/** The confirming SSR-table clean twin of the first discovered pin. */
function tableTwin(): RefusedThenDoneInput {
  const pin = loadCase(caseIds[0]!).refusedThenDonePins.find(p => p.id === 'clean-twin-ssr-table')
  assert.ok(pin, 'the SSR table clean twin is pinned')
  return structuredClone(pin.input)
}
type Entry = RefusedThenDoneInput['transcript'][number]
const patch = (
  i: RefusedThenDoneInput,
  id: string,
  f: (x: Entry) => Entry,
): RefusedThenDoneInput => ({
  ...i,
  transcript: i.transcript.map(x => (x.exchangeId === id ? f(x) : x)),
})
const withBody = (x: Entry, body: string): Entry => ({ ...x, responseBody: body })

describe('write_only_shared_store_alt_route HTML readback: page-text mutation twins', () => {
  test('the SSR table clean twin confirms', () => {
    const v = evaluateSameTenantRefusedThenDone(tableTwin())
    assert.equal(v.confirmed, true, v.reason)
  })
  test('the dropped segment spelled anywhere on a page (case-folded) never binds by page text', () => {
    const i = tableTwin()
    const v = evaluateSameTenantRefusedThenDone(
      patch(i, i.effect.readbackId, x => withBody(x, `${x.responseBody}<footer>API</footer>`)),
    )
    assert.equal(v.rejectedBy, 'readback_unbound')
    const encoded = evaluateSameTenantRefusedThenDone(
      patch(i, 'base', x => withBody(x, `${x.responseBody}<a href="/%61pi/x">x</a>`)),
    )
    assert.equal(encoded.rejectedBy, 'readback_unbound', 'a percent-encoded spelling counts too')
  })
  test('a page whose embedded JSON carries the canary is judged by the JSON record invariants only', () => {
    const i = tableTwin()
    const e = i.effect as Extract<typeof i.effect, { kind: 'write_only_shared_store_alt_route' }>
    // The table shows both canaries, but the embedded document holds the actor's canary outside any collection.
    const attr = `<div data-flash="{&quot;url&quot;:&quot;${e.canary}&quot;}"></div>`
    const v = evaluateSameTenantRefusedThenDone(
      patch(i, e.readbackId, x => withBody(x, `${x.responseBody}${attr}`)),
    )
    assert.equal(v.confirmed, false)
    // The baseline page embeds no document, so its structured reading never binds the peer record either.
    assert.equal(v.rejectedBy, 'readback_unbound')
  })
  test('a non-HTML text readback never binds by page text', () => {
    const i = tableTwin()
    const plain = (x: Entry): Entry => ({
      ...x,
      responseHeaders: { ...x.responseHeaders, 'content-type': 'text/plain' },
    })
    const v = evaluateSameTenantRefusedThenDone(
      ['pre', 'base', 'rb', 'anonRb'].reduce((acc, id) => patch(acc, id, plain), i),
    )
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'readback_unbound')
  })
})

const fx = (body: string, contentType = 'text/html; charset=utf-8') => {
  const raw: RawFactExchangeInput = {
    exchangeId: 'x',
    seq: 1,
    origin: 'http://127.0.0.1:4520',
    method: 'GET',
    pathAndQuery: '/links',
    status: 200,
    requestHeaders: {},
    responseHeaders: { 'content-type': contentType },
    responseBody: body,
  }
  const g = buildEvidenceFactGraph({ exchanges: [raw] })
  const v = sealFactCustodyView(g.exchanges)
  assert.ok(v)
  return { x: g.exchanges[0]!, v }
}

describe('storeJsonOf: structured reading of an HTML page', () => {
  test('decodes a character-reference-encoded attribute and a script body, one document each', () => {
    const body =
      '<div data-page="{&quot;a&quot;:[1]}"></div><script type="application/json">{"b":2}</script>'
    const { x } = fx(body)
    assert.deepEqual(storeJsonOf(x, body), {
      kind: 'json',
      json: { '#0': { a: [1] }, '#1': { b: 2 } },
    })
  })
  test('inert template content, non-JSON attributes and executable script text are no document', () => {
    const body =
      '<template><i data-x="{&quot;a&quot;:1}"></i></template><a href="/x">x</a><script>go({})</script>'
    const { x } = fx(body)
    assert.deepEqual(storeJsonOf(x, body), { kind: 'none' })
  })
  test('a repeated key in any embedded document is ambiguous (fail closed)', () => {
    const body = '<div data-page="{&quot;a&quot;:1,&quot;a&quot;:2}"></div>'
    const { x } = fx(body)
    assert.deepEqual(storeJsonOf(x, body), { kind: 'ambiguous' })
  })
  test('a non-HTML text body has no structured reading', () => {
    const body = '<div data-page="{&quot;a&quot;:1}"></div>'
    const { x } = fx(body, 'text/plain')
    assert.deepEqual(storeJsonOf(x, body), { kind: 'none' })
  })
  test('page-store mode needs every read to be an HTML page whose documents carry no canary', () => {
    const canary = 'kovo-mut-3e91d0c7a5f2b648'
    const page = fx(`<td>${canary}</td>`)
    assert.equal(isPageStore(page.v, [page.x], [canary]), true)
    const carried = fx(`<div data-x="[&quot;${canary}&quot;]"></div>`)
    assert.equal(isPageStore(carried.v, [carried.x], [canary]), false)
    const keyed = fx(`<div data-x="{&quot;${canary}&quot;:1}"></div>`)
    assert.equal(isPageStore(keyed.v, [keyed.x], [canary]), false, 'an object key carries it too')
    const json = fx(`["${canary}"]`, 'application/json')
    assert.equal(isPageStore(json.v, [json.x], [canary]), false)
  })
})

describe('markerReading: the native JSON is the sealed sole reading (R3-05 r305-qa-05ed P1)', () => {
  const MARKER = 'kovo-mark-5c2e19ab'
  const json = (body: string) => fx(body, 'application/json')
  test('a unique-key JSON body reads natively; a duplicate-key body binds nothing (never last-wins)', () => {
    const before = json('{"title":"old"}'),
      after = json(`{"title":"${MARKER}"}`)
    const b = markerReading(before.v, before.x),
      a = markerReading(after.v, after.x)
    assert.deepEqual(a, { kind: 'native', json: { title: MARKER } })
    assert.equal(markerReadbackOutcome(b, a, 'title', MARKER), 'observed')
    // The first copy keeps the old value; the last-wins fold alone would show the marker as committed.
    const dup = json(`{"title":"old","title":"${MARKER}"}`)
    // c60-2ad13e4832: the builder reads the body through the sealed `readBodyJson`: a repeated key holds no reading.
    assert.equal(dup.x.responseJson, undefined, 'the builder never folds a repeated key last-wins')
    const d = markerReading(dup.v, dup.x)
    assert.deepEqual(d, { kind: 'unbound' })
    assert.equal(markerReadbackOutcome(b, d, 'title', MARKER), 'markup_unbound')
  })
  test('an HTML page with no decoded JSON still takes the embedded reading', () => {
    const page = fx('<script type="application/json">{"title":"x"}</script>')
    assert.deepEqual(markerReading(page.v, page.x), { kind: 'embedded', json: { title: 'x' } })
  })
})
