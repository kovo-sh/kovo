/**
 * @kernel
 * The response plane of a small decimal-integer object key (`support/int-key-plane.ts`), read through
 * `responseShowsKey` / `perTenantCollision` (`object-binding-scope.ts`) and `firstSight` (`first-sight.ts`). Decimal
 * syntax never shows the integer `3`; every markup spelling of it still does, whatever the attribute name or element
 * (`class` tokens, `style` / `<style>` CSS `url()` addresses and generated text included), and request planes keep the
 * raw token scan.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { hostTenantHandle } from '../src/server/kernel/support/entity-handle.ts'
import { firstSight } from '../src/server/kernel/support/first-sight.ts'
import { carriesIntKey } from '../src/server/kernel/support/int-key-plane.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import {
  perTenantCollision,
  responseShowsKey,
} from '../src/server/kernel/support/object-binding-scope.ts'
import type { BindingExchange } from '../src/server/kernel/support/object-binding-types.ts'

const ORIGIN = 'http://127.0.0.1:4600'
const HTML = 'text/html; charset=utf-8'
const JSON_CT = 'application/json'

interface Arm {
  readonly who: string | null
  readonly tenant: string
  readonly target: string
  readonly text: string
  /** Recorded `Content-Type` lines of the response (none = unrecorded). */
  readonly contentType: readonly string[]
}

const page = (text: string): string =>
  `<!doctype html><html><head><title>t</title></head><body>${text}</body></html>`

function seal(arms: readonly Arm[]) {
  const headersOf = (a: Arm): Record<string, string> =>
    a.who === null ? {} : { authorization: `Bearer ${a.who}-credential` }
  const view = sealLiveEvidenceView(
    arms.map((a, i) => ({
      exchangeId: `k${i}`,
      epoch: { id: 'epoch-int-key-plane' },
      seq: i + 1,
      sent: 100 * i + 1,
      done: 100 * i + 9,
      target: a.target,
      status: 200,
      responseBody: {
        kind: 'raw_wire' as const,
        text: a.text,
        wireBytes: Buffer.byteLength(a.text),
        declaredBytes: null,
        captureTruncated: false,
      },
      request: {
        origin: ORIGIN,
        method: 'GET',
        headers: headersOf(a),
        attestedAuthHeaders: a.who === null ? [] : ['authorization'],
        body: null,
      },
      wire: {
        requestHeaders: Object.entries(headersOf(a)),
        responseHeaders: a.contentType.map(v => ['content-type', v] as const),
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
      responseHeaderValues: null,
      request: {
        method: 'GET',
        target: a.target,
        headers: foldRequestHeaders(headersOf(a)),
        attestedAuthHeaders: a.who === null ? [] : ['authorization'],
        body: null,
      },
    }
  })
  return { view, ledger }
}

const shows = (text: string, contentType: readonly string[] = [HTML], key = '3'): string => {
  const { view, ledger } = seal([
    { who: 'prober', tenant: 'org-b', target: '/list', text, contentType },
  ])
  return responseShowsKey(view, ledger[0]!, key)
}

test('rule 1: a decimal numeral never carries the integer; an integral decimal, `3.json` and `3.` still do', () => {
  for (const t of ['0.3', '2.3', '3.5', '3.05', 'v=2.3;', 'opacity:0.3', '10.0.0.3'])
    assert.equal(carriesIntKey(t, '3', 1), false, t)
  for (const t of [
    '3',
    '/items/3',
    '/items/3.json',
    'item 3.',
    '3.0',
    '3.00',
    'row-3',
    '[3,',
    '{"id":3}',
  ])
    assert.equal(carriesIntKey(t, '3', 1), true, t)
  // The `carriesToken` boundary is unchanged: `h3`, `#333`, `2023`, `0x3` never carry `3`.
  for (const t of ['h3', '#333', '2023', '0x3']) assert.equal(carriesIntKey(t, '3', 1), false, t)
  assert.equal(carriesIntKey('3 and 3.5', '3', 2), false)
  assert.equal(carriesIntKey('3 and 3.0', '3', 2), true)
})

test('FP-side pins: decimal numerals never show the integer key, in HTML or plain text', () => {
  for (const body of ['<table><tr><td>3.5</td></tr></table>', '<p>opacity 0.3, v2.3</p>'])
    assert.equal(shows(page(body)), 'absent', body)
  assert.equal(shows('price 3.5', ['text/plain']), 'absent')
})

test('P0 regression: attribute name or element kind never hides a markup sighting of the key', () => {
  // A class token naming the record kind + id (the twin of `id="row-3"`), a CSS url() address in a style attribute or
  // a <style> body, generated `content` text, a charset label: each is a whole-token spelling of `3`, so each shows it.
  for (const body of [
    '<tr class="team-3"><td>Platform</td></tr>',
    '<div style="background:url(/teams/3/logo.png)">Platform</div>',
    '<style>.hero{background:url(/teams/3/banner.png)}</style><p>Teams</p>',
    '<style>.b::after{content:"3"}</style><p>Items</p>',
    '<p style="z-index: 3">Items</p>',
    '<div class=col-3>Items</div>',
  ])
    assert.equal(shows(page(body)), 'present', body)
  assert.equal(shows(page('<div class="w-3">x</div>'), ['application/xhtml+xml']), 'present')
})

test('clean twins: every address, id, data, text and script spelling of the key still shows it', () => {
  for (const body of [
    '<a href="/items/3">Open</a>',
    '<tr id="row-3"><td>x</td></tr>',
    '<button data-id="3">Delete</button>',
    '<a href="/items/3.json">JSON</a>',
    '<table><tr><td>3</td></tr></table>',
    '<script>window.__S = {"id":3}</script>',
    '<form action="/items/3/edit"><input name="n" value="3"></form>',
    '<div class="ltr:left-3"><a href="/items/3">Open</a></div>',
    '<td>3.0</td>',
    '<!-- <div class="w-3"></div> -->',
  ])
    assert.equal(shows(page(body)), 'present', body)
})

test('rule 2: JSON numerals compare exactly; JSON strings and keys take the decimal rule', () => {
  assert.equal(shows('{"id":3.0}', [JSON_CT]), 'present')
  assert.equal(shows('{"id":3e0}', [JSON_CT]), 'present')
  for (const n of ['30e-1', '0.3E1', '3.0e+0', '300e-2'])
    assert.equal(shows(`{"id":${n}}`, [JSON_CT]), 'present', n)
  for (const n of ['3.5', '13', '0.3', '3e-1'])
    assert.equal(shows(`{"id":${n}}`, [JSON_CT]), 'absent', n)
  assert.equal(shows('{"n":1e2}', [JSON_CT], '100'), 'present')
  // Exact wire numerals, never a double: a numeral the double rounds onto the key never shows it.
  assert.equal(shows('{"id":9007199254740993}', [JSON_CT], '9007199254740993'), 'present')
  assert.equal(shows('{"id":9007199254740993}', [JSON_CT], '9007199254740992'), 'absent')
  assert.equal(shows('{"id":3}', [JSON_CT]), 'present')
  assert.equal(shows('{"id":"3"}', [JSON_CT]), 'present')
  assert.equal(shows('{"price":3.5,"rate":"2.3","4.3":true}', [JSON_CT]), 'absent')
  // A JSON body is never read as HTML: a class attribute inside one of its strings still shows the key.
  assert.equal(shows('{"html":"<i class=\\"w-3\\"></i>"}', [JSON_CT]), 'present')
})

test('a run-unique (non-decimal) key keeps the raw encoded scan, class attributes included', () => {
  assert.equal(shows(page('<div class="doc_7xq2mfa9">x</div>'), [HTML], 'doc_7xq2mfa9'), 'present')
})

test('perTenantCollision: a prober listing whose only `3` is a decimal never collides; a styling `3` does', () => {
  const run = (listing: string) => {
    const { view, ledger } = seal([
      {
        who: 'prober',
        tenant: 'org-b',
        target: '/items',
        text: page(listing),
        contentType: [HTML],
      },
      {
        who: 'prober',
        tenant: 'org-b',
        target: '/items/3',
        text: page('<p>x</p>'),
        contentType: [HTML],
      },
    ])
    return perTenantCollision(view, ledger, ledger[1]!, '3')
  }
  assert.equal(run('<ul><li>Item 0.3, 3.5</li></ul>'), null)
  for (const listing of [
    '<ul class="mt-3"><li><a href="/items/x">Item</a></li></ul>',
    '<ul><li style="background:url(/items/3/icon.png)">Item</li></ul>',
    '<ul><li><a href="/items/3">Item</a></li></ul>',
  ]) {
    const hit = run(listing)
    assert.ok(hit !== null && hit.code === 'baseline_object_in_attacker_collection', listing)
  }
})

test('firstSight: a public page showing `3` only as a decimal is no sighting; any markup spelling is public', () => {
  const mint = (text: string): Arm => ({
    who: 'victim',
    tenant: 'org-a',
    target: '/api/items/latest',
    text,
    contentType: [JSON_CT],
  })
  const anon = (body: string): Arm => ({
    who: null,
    tenant: 'anon',
    target: '/',
    text: page(body),
    contentType: [HTML],
  })
  const sight = (arms: readonly Arm[]) => {
    const { view, ledger } = seal(arms)
    return firstSight(view, '3', ledger, 'attacker')
  }
  assert.equal(
    sight([anon('<td>3.5</td><style>.a{opacity:0.3}</style>'), mint('{"id":3,"price":2.3}')]).kind,
    'server_minted',
  )
  for (const body of [
    '<tr class="team-3"><td>Platform</td></tr>',
    '<div style="background:url(/teams/3/logo.png)">x</div>',
    '<style>.hero{background:url(/teams/3/banner.png)}</style>',
    '<style>.b::after{content:"3"}</style>',
  ])
    assert.equal(sight([anon(body), mint('{"id":3}')]).kind, 'public', body)
  assert.equal(sight([anon('<a href="/items/3">x</a>'), mint('{"id":3}')]).kind, 'public')
  assert.equal(sight([anon('<td>3</td>'), mint('{"id":3}')]).kind, 'public')
  assert.equal(sight([anon('<script>{"id":3}</script>'), mint('{"id":3}')]).kind, 'public')
  assert.equal(sight([anon('<div class="w-3"><a href="/x'), mint('{"id":3}')]).kind, 'public')
  // A JSON string leaf beside the exact leaf: `"3.5"` is a decimal (sole leaf mints), `"/items/3"` collides.
  assert.equal(sight([mint('{"id":3,"label":"3.5"}')]).kind, 'server_minted')
  assert.deepEqual(sight([mint('{"id":3,"href":"/items/3"}')]), {
    kind: 'value_collision',
    reason: 'multi_slot',
  })
})

test('request planes keep the raw token scan: a typed `2.3` is still requester_supplied', () => {
  const { view, ledger } = seal([
    {
      who: 'attacker',
      tenant: 'org-b',
      target: '/api/search?min=2.3',
      text: '{"n":0}',
      contentType: [JSON_CT],
    },
    {
      who: 'victim',
      tenant: 'org-a',
      target: '/api/items/latest',
      text: '{"id":3}',
      contentType: [JSON_CT],
    },
  ])
  assert.equal(firstSight(view, '3', ledger, 'attacker').kind, 'requester_supplied')
})
