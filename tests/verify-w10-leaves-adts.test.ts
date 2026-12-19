/**
 * Wave-10 verify ADT leaves: the explore canary, wire-credential, `kovo.ws`, tier-3 approval, race-twin and timing-dose
 * header fields read the shared `HeaderBag` plane (case-insensitive `headerCI`, null-safe); `kovo.fetchPageBundles`
 * reads each `kovo.get` body as a `CapturedResponseBody` (whole text or broker-cut prefix); the script-facing
 * `ProveResponseView` is tagged by `bodyTruncated`. The scanner pin keeps the nine burned symbols ADT-typed.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import { scanSource } from '../scripts/check-adt-primitive-debt.mts'
import { kovoFetchPageBundles } from '../src/server/verify/coding-prove/prove-page-bundles.ts'
import { protocolWireCredentialsOf } from '../src/server/verify/coding-prove/prove-protocol-wire-credentials.ts'
import { redirectCanaryOriginOf } from '../src/server/verify/coding-prove/prove-explore-redirect-canary.ts'
import {
  buildProveResponseHelpers,
  type ProveResponseView,
} from '../src/server/verify/coding-prove/prove-response-helpers.ts'
import { requestMediaTypeOf } from '../src/server/verify/inline/race-twin-request-identity.ts'

test('redirect canary reads Location case-insensitively off the header plane; a null plane is no redirect', () => {
  const canaries = new Set(['https://canary.kovo.invalid'])
  const ex = (responseHeaders: Record<string, string> | null) => ({
    status: 302,
    origin: 'https://app.test',
    pathAndQuery: '/login',
    responseHeaders,
  })
  for (const name of ['location', 'Location', 'LOCATION'])
    assert.equal(
      redirectCanaryOriginOf(ex({ [name]: ' https://canary.kovo.invalid/cb ' }), canaries),
      'https://canary.kovo.invalid',
      name,
    )
  assert.equal(redirectCanaryOriginOf(ex({ location: 'https://other.test/' }), canaries), undefined)
  assert.equal(redirectCanaryOriginOf(ex(null), canaries), undefined)
})

test('race-twin media type reads Content-Type through headerCI (any case, parameters dropped, null-safe)', () => {
  assert.equal(
    requestMediaTypeOf({ 'Content-Type': 'Application/X-WWW-Form-Urlencoded; charset=utf-8' }),
    'application/x-www-form-urlencoded',
  )
  assert.equal(requestMediaTypeOf({ 'CONTENT-TYPE': 'application/json' }), 'application/json')
  assert.equal(requestMediaTypeOf({}), '')
  assert.equal(requestMediaTypeOf(null), '')
})

test('wire credentials: a null request header plane presents nothing and still reports unknown custody', () => {
  assert.deepEqual(protocolWireCredentialsOf(null, undefined), {
    presented: [],
    attached: null,
    observedValid: false,
  })
})

test('ProveResponseView is tagged by bodyTruncated and keeps the flat script shape and key order', () => {
  const whole = buildProveResponseHelpers({
    status: 200,
    headers: { 'Content-Type': 'text/plain' },
    body: 'all of it',
    exchangeId: 'ex-1',
  })
  const cut = buildProveResponseHelpers({
    status: 200,
    headers: { 'X-Kovo-Truncated': '1' },
    body: 'prefix',
    exchangeId: 'ex-2',
  })
  assert.equal(whole.bodyTruncated, false)
  assert.equal(cut.bodyTruncated, true)
  const narrow = (v: ProveResponseView): string =>
    v.bodyTruncated ? `prefix:${v.body}` : `whole:${v.text}`
  assert.equal(narrow(whole), 'whole:all of it')
  assert.equal(narrow(cut), 'prefix:prefix')
  assert.deepEqual(Object.keys(whole).slice(0, 7), [
    'status',
    'ok',
    'headers',
    'body',
    'text',
    'bodyTruncated',
    'exchangeId',
  ])
  assert.ok(Object.isFrozen(cut))
})

test('fetchPageBundles reads each kovo.get body as complete-or-truncated and reports every cut', async () => {
  const pages: Record<string, { status: number; body: string; bodyTruncated: boolean }> = {
    '/': { status: 200, body: '<script src="/a.js"></script><p>needle</p>', bodyTruncated: false },
    '/a.js': { status: 200, body: 'var needle = 1', bodyTruncated: true },
  }
  const fetchBundles = kovoFetchPageBundles(
    async (_persona, url) => pages[new URL(String(url), 'http://h.test').pathname],
    null,
  )
  const res = await fetchBundles('owner', '/', { match: 'needle', contextChars: 2 })
  assert.equal(res.bodyTruncated, false)
  assert.deepEqual(res.truncatedBundles, ['/a.js'])
  assert.deepEqual(
    res.bundles.map(b => [b.url, b.bodyTruncated, b.bytes]),
    [['/a.js', true, Buffer.byteLength('var needle = 1')]],
  )
  assert.deepEqual(
    res.matches.map(m => [m.url, m.bodyTruncated]),
    [
      ['/', false],
      ['/a.js', true],
    ],
  )
})

test('scanner pin: burned wave-10 verify leaves stay ADT-typed', () => {
  const CP = 'src/server/verify/coding-prove'
  const IN = 'src/server/verify/inline'
  const burned: Record<string, string> = {
    [`${CP}/prove-explore-foreign-canary.ts`]: 'ForeignCanaryExchangeView.requestHeaders',
    [`${CP}/prove-explore-redirect-canary.ts`]: 'RedirectCanaryExchangeView.responseHeaders',
    [`${CP}/prove-page-bundles.ts`]: 'PageResponseView.body',
    [`${CP}/prove-protocol-wire-credentials.ts`]: 'protocolWireCredentialsOf(requestHeaders)',
    [`${CP}/prove-response-helpers.ts`]: 'ProveResponseView.body',
    [`${CP}/prove-ws-external.ts`]: 'CodingProveWsInput.headers',
    [`${IN}/exec-verify-exchange.ts`]: 'ExecTier3ApprovalInput.headers',
    [`${IN}/race-twin-request-identity.ts`]: 'requestMediaTypeOf(headers)',
    [`${IN}/timing-dose-carriers.ts`]: 'DoseCarrierRequest.requestHeaders',
  }
  for (const [rel, symbol] of Object.entries(burned)) {
    const hits = scanSource(rel, readFileSync(rel, 'utf8'))
    assert.ok(!hits.some(h => h.symbol === symbol), `${rel}: ${symbol} regressed`)
    assert.deepEqual(hits, [], `${rel}: no primitive-debt hits remain`)
  }
})
