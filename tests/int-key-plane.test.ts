/**
 * @kernel
 * The response plane of a small decimal-integer object key (`support/int-key-plane.ts`), read through
 * `carriesIntKey` and `firstSight` (`first-sight.ts`). Decimal
 * syntax never shows the integer `3`; every markup spelling of it still does, whatever the attribute name or element
 * (`class` tokens, `style` / `<style>` CSS `url()` addresses and generated text included), and request planes keep the
 * raw token scan.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { hostTenantHandle } from '../src/server/kernel/support/entity-handle.ts'
import { firstSight, type SightingExchange } from '../src/server/kernel/support/first-sight.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import { carriesIntKey } from '../src/server/kernel/support/int-key-plane.ts'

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
  const ledger: SightingExchange[] = arms.map((a, i) => {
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
