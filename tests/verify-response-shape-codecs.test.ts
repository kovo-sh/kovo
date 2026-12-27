/**
 * Response / request shape readers route through the canonical codecs instead of ad-hoc sniffers:
 *   - the armed page's live-markup fact reads the serialized DOM through the shared WHATWG tokenizer (a quoted `<`
 *     inside an attribute value never opens a tag);
 *   - the arm request document frames a body as a form only via its declared `Content-Type` (or, header-less, when
 *     it is the WHATWG urlencoded serializer's exact output): XML / base64 bodies holding `=` stay text;
 *   - `kovo.fetchPageBundles` reads inline import maps as JSON and inline scripts as `ts.createScanner` string tokens.
 *
 * Hermetic: in-memory browser port and `kovo.get` fakes; no Chromium, no network, well under 5s.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import type { RuntimeBrowserVisitResult } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { kovoFetchPageBundles } from '../src/server/verify/coding-prove/prove-page-bundles.ts'
import { frameProveHttpResponse } from '../src/server/verify/coding-prove/prove-web-response.ts'
import { armRequestDocumentOf } from '../src/server/verify/inline/arm-request-document.ts'
import { liveNavigation, sweptNavigation } from './helpers/armed-navigation-record.ts'
import { withRenderedLivePages } from './helpers/rendered-live-page.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'

const ORIGIN = 'http://127.0.0.1:9'
const NONCE = 'kvnonce0123456789abcdef'

function visitResult(url: string, domHtml: string): RuntimeBrowserVisitResult {
  return {
    status: 200,
    finalUrl: url,
    title: '',
    domText: '',
    domHtml,
    domHtmlTruncated: false,
    exchangesOmitted: 0,
    exchanges: [],
    console: [],
    steps: [],
    documentLoad: { url, finalUrl: url, status: 200, hops: [{ url, status: 200 }] },
    c8Attested: false,
    hydration: QUIESCED_HYDRATION,
    c8Attestation: null,
  }
}

/** The live-markup fact of one render, read off a script's live page and off the host's isolated visit alike. */
async function liveMarkupFact(domHtml: string): Promise<boolean> {
  const render = async (_persona: string, url: string) => visitResult(url, domHtml)
  const runtime = withRenderedLivePages({ visitPage: render, runSession: render })
  const nav = { persona: 'alice', url: `${ORIGIN}/page`, nonce: NONCE, role: 'probe' } as const
  const live = await liveNavigation(runtime, nav)
  const swept = await sweptNavigation(runtime, nav)
  assert.equal(live.renderedMarkupCarriesNonce, swept.renderedMarkupCarriesNonce)
  return swept.renderedMarkupCarriesNonce
}

describe('armed page live-markup fact reads the WHATWG tokenizer', () => {
  test('a quoted < inside an attribute value is not live markup', async () => {
    assert.equal(await liveMarkupFact(`<p><a title="<script x">ok</a>${NONCE}</p>`), false)
    assert.equal(await liveMarkupFact(`<p title="a<b">${NONCE}</p>`), false)
  })

  test('escaped text, comments, RCDATA and template content are not live', async () => {
    assert.equal(await liveMarkupFact(`<p>&lt;b ${NONCE}&gt;</p>`), false)
    assert.equal(await liveMarkupFact(`<!-- <b ${NONCE} -->`), false)
    assert.equal(await liveMarkupFact(`<textarea>${NONCE}</textarea>`), false)
    assert.equal(await liveMarkupFact(`<template><img src="${NONCE}"></template>`), false)
  })

  test('attribute values, attribute names and raw-text bodies are live', async () => {
    assert.equal(await liveMarkupFact(`<img src="x" alt="${NONCE}">`), true)
    assert.equal(await liveMarkupFact(`<div ${NONCE}="1"></div>`), true)
    assert.equal(await liveMarkupFact(`<script>var a = '${NONCE}'</script>`), true)
    assert.equal(await liveMarkupFact(`<a title="x>y">t</a><style>${NONCE}</style>`), true)
  })
})

describe('arm request document frames forms by Content-Type', () => {
  const carrierOf = (body: string, headers?: Record<string, string>) =>
    armRequestDocumentOf({ method: 'POST', path: '/api', body, ...(headers ? { headers } : {}) })
      ?.carrier

  test('XML and base64 bodies containing = are never form-urlencoded', () => {
    const xml = '<?xml version="1.0"?><item id="7"/>'
    assert.equal(carrierOf(xml, { 'Content-Type': 'application/xml' }), 'text')
    assert.equal(carrierOf(xml), 'text')
    assert.equal(carrierOf('aGVsbG8=', { 'content-type': 'application/octet-stream' }), 'text')
    assert.equal(carrierOf('aGk/dGhlcmU='), 'text')
    assert.equal(carrierOf('aGVsbG8gd29ybGQ=='), 'text')
    assert.equal(carrierOf('a=1&b=2', { 'Content-Type': 'text/plain' }), 'text')
  })

  test('declared and header-less urlencoded bodies stay forms', () => {
    const declared = armRequestDocumentOf({
      method: 'POST',
      path: '/api',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded; charset=utf-8' },
      body: 'id=7&note=a%20b',
    })
    assert.deepEqual(declared, {
      carrier: 'form',
      document: { __proto__: null, id: '7', note: 'a b' },
      queryKeys: [],
    })
    assert.equal(carrierOf('id=7&id=8&note=n'), 'form')
  })
})

describe('kovo.fetchPageBundles extracts assets without regex scanning', () => {
  async function bundleUrlsOf(html: string): Promise<readonly string[]> {
    const get = async (_persona: unknown, url: unknown) =>
      frameProveHttpResponse(
        {
          method: 'GET',
          status: 200,
          origin: 'https://app.test',
          pathAndQuery: String(url),
          responseHeaders: {},
          exchangeId: 'gx-1',
        },
        url === '/page' ? html : '',
        t => t,
      )
    const result = await kovoFetchPageBundles(get, null)('alice', '/page', { maxBundles: 0 })
    return result.bundleUrls
  }

  test('import-map addresses are read as JSON (prefix addresses skipped)', async () => {
    const map = JSON.stringify({
      imports: { app: '/js/app.js', lib: '/lib/', util: './util.mjs?v=2' },
      scopes: { '/admin/': { panel: '/admin/panel.js' } },
    })
    assert.deepEqual(await bundleUrlsOf(`<script type="importmap">${map}</script>`), [
      '/js/app.js',
      '/util.mjs?v=2',
      '/admin/panel.js',
    ])
    assert.deepEqual(await bundleUrlsOf('<script type="importmap">{"imports":</script>'), [])
  })

  test('JS string tokens yield literal URLs and quoted URLs in streamed data', async () => {
    const script = [
      `import('/chunks/a.js'); const b = "./b.mjs"`,
      `// "/chunks/commented.js"`,
      `/* '/chunks/block.js' */`,
      `const re = /"\\/chunks\\/regex.js"/; const t = \`/chunks/\${name}.js\``,
      `const escaped = "\\/chunks\\/escaped.js"`,
      `self.push([1, "2:I[\\"/chunks/streamed.js\\",[]]"])`,
      `const notAsset = "/chunks/style.css"`,
      `const incomplete = "/chunks/incomplete.js!`,
    ].join('\n')
    assert.deepEqual(await bundleUrlsOf(`<script>${script}</script>`), [
      '/chunks/a.js',
      '/b.mjs',
      '/chunks/streamed.js',
    ])
  })
})
