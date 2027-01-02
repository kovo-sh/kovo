/**
 * What a script gets back from a cross-site block: the standard frozen `KovoResponse` (the page's own body stays with
 * the host), and a typed `browser_unavailable` without a browser. Hermetic: no browser, no wire.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import type { CrossSiteWireExchange } from '../src/server/core/ports/browser-witness.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { crossSiteDiffResponseView } from '../src/server/verify/coding-prove/prove-cross-site.ts'
import { isProveResponseView } from '../src/server/verify/coding-prove/prove-web-response.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const TARGET = 'http://127.0.0.1:9'
const PAGE_BODY = '{"private":"body-only-the-host-saw"}'

const exchange: CrossSiteWireExchange = {
  ...{ sealed: true, loadFailed: false, browserContextId: 'ctx', frameId: 'f' },
  ...{ initiatorOrigin: 'http://kovo-xs-0.invalid', resourceType: 'document', method: 'POST' },
  url: `${TARGET}/settings?note=minted-value`,
  requestHeaders: { kind: 'lossless', lines: [] },
  requestEntity: { kind: 'lossless', mediaType: '', text: '' },
  attachedCookies: { kind: 'lossless', cookies: [] },
  status: 200,
  responseHeaders: {
    kind: 'lossless',
    lines: [
      { name: 'Content-Type', value: 'application/json' },
      { name: 'Vary', value: 'Origin' },
      { name: 'vary', value: 'Cookie' },
      { name: 'Set-Cookie', value: 'a=1; Path=/' },
      { name: 'Set-Cookie', value: 'b=2; Path=/' },
      { name: 'X-Echo', value: 'minted-value' },
    ],
  },
  responseEntity: { kind: 'lossless', mediaType: 'application/json', text: PAGE_BODY },
  hostSpan: { sent: 1, done: 2 },
}
const mask = (text: string): string => text.replaceAll('minted-value', 'HANDLE')

describe('crossSiteDiffResponseView', () => {
  test('is the standard frozen response: masked status line and headers, no body', async () => {
    const view = crossSiteDiffResponseView(exchange, mask)
    assert.equal(isProveResponseView(view), true)
    assert.equal(Object.isFrozen(view), true)
    assert.deepEqual([view.status, view.ok, view.bodyTruncated], [200, true, true])
    assert.equal(view.url, `${TARGET}/settings?note=HANDLE`)
    assert.equal(view.headers.get('X-Echo'), 'HANDLE')
    assert.equal(view.headers.get('vary'), 'Origin, Cookie')
    assert.equal(view.headers.get('set-cookie'), 'a=1; Path=/\nb=2; Path=/')
    assert.equal(await view.text(), '')
    assert.equal((await view.bytes()).length, 0)
    await assert.rejects(view.json(), SyntaxError)
    await assert.rejects(view.clone().json(), SyntaxError)
    for (const key of ['location', 'cookies', 'header', 'match', 'input', 'meta'])
      assert.equal(key in view, false, key)
  })

  test('never holds the bytes the host recorded for the page', async () => {
    const view = crossSiteDiffResponseView(exchange, mask)
    const read = [JSON.stringify(view), await view.text(), Buffer.from(await view.bytes())]
    assert.doesNotMatch(read.join('\n'), /body-only-the-host-saw/)
  })

  test('an arm without a recorded request reads as status 0, in the same shape', async () => {
    const view = crossSiteDiffResponseView(null, mask)
    assert.equal(isProveResponseView(view), true)
    assert.deepEqual([view.status, view.ok, view.url, view.bodyTruncated], [0, false, '', true])
    await assert.rejects(view.json(), SyntaxError)
  })
})

describe('a round without a cross-site browser', () => {
  for (const call of [
    'kovo.crossSite()',
    "kovo.crossSite.submitForm(kovo.users.anon, { action: '/x' })",
    "kovo.crossSite.ws(kovo.users.anon, { url: '/x' })",
  ])
    test(`${call} rejects browser_unavailable`, async () => {
      const host = createCodingProveHost({
        ...proveHostTestPorts(),
        ...{ runId: 'cross-site-response-view', targetOrigin: TARGET },
        personas: attestedPersonas([
          { id: 'alice', tenant: 't', role: 'member', authenticated: true, routingHeaders: {} },
        ]),
        send: async () => ({ status: 200, headers: {}, body: '' }),
      })
      const out = await host.runProofScript({ oracle: 'browser_csrf', script: `await ${call}` })
      assert.deepEqual([out.confirmed, out.reasonCode], [false, 'browser_unavailable'])
      assert.match(
        out.hint ?? '',
        /^browser_unavailable: .*kovo\.crossSite: cross_site_unavailable: /,
      )
    })

  test('an unknown persona names the entries to pass instead', async () => {
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      ...{ runId: 'cross-site-unknown-persona', targetOrigin: TARGET },
      personas: attestedPersonas([
        { id: 'alice', tenant: 't', role: 'member', authenticated: true, routingHeaders: {} },
      ]),
      send: async () => ({ status: 200, headers: {}, body: '' }),
    })
    const script =
      "const who: any = 'owner'\nawait kovo.crossSite.submitForm(who, { action: '/x' })"
    const out = await host.runProofScript({ oracle: 'browser_csrf', script })
    assert.equal(out.reasonCode, 'sandbox_api_misuse')
    assert.match(out.hint ?? '', /unknown persona "owner": pass an entry of kovo\.users/)
  })
})
