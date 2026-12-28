/**
 * What a listed host may be asked for (`sign-in-listed-hosts.ts`): only an address that the page's own file names as one whole
 * reference. A script can put an address together from words of that file, one secret character per path segment. The test
 * says what CDP says.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { ListedHostGate } from '../src/server/boundary/auth/sign-in-listed-hosts.ts'
import type { PlaywrightCdpSession } from '../src/server/boundary/browser/launch.ts'
import { toLosslessHeaderList } from '../src/server/core/http/header-planes.ts'

const CDN = 'https://cdn.example.test'
const LOGIN = 'http://app-a:3000/login'

/** Why a page part at `address` is refused that the file `file`, sent as `text`, asks for; null when it may load. */
async function refusal(text: string, address: string, file = LOGIN): Promise<string | null> {
  const listeners = new Map<string, (event: unknown) => void>()
  const session = {
    on: (event: string, listener: (event: unknown) => void) => void listeners.set(event, listener),
    send: async (method: string) =>
      method === 'Network.getResponseBody' ? { body: text, base64Encoded: false } : { cookies: [] },
  } as unknown as Pick<PlaywrightCdpSession, 'send' | 'on'>
  const gate = new ListedHostGate(new Set([CDN]), 1_000)
  gate.attachPage(session)
  const started = (requestId: string, url: string, initiator: object) =>
    listeners.get('Network.requestWillBeSent')?.({ requestId, request: { url }, initiator })
  started('file', file, {})
  listeners.get('Network.loadingFinished')?.({ requestId: 'file' })
  started('part', address, { url: file })
  return await gate.refuses({
    ...{ requestId: 'hop', networkId: 'part', resourceType: 'Font', method: 'GET' },
    ...{ url: new URL(address), headers: toLosslessHeaderList([]), hasBody: false },
  })
}

test('an address put together from words of the file is refused', async () => {
  const html = `<script src="${CDN}/v8/sdk.js?v=1"></script><p>a b c 1 2 3 /v8/other.js</p>`
  for (const path of [
    '/a/b/c',
    '/v8/1/sdk.js',
    '/v8',
    '/v8/sdk.js',
    '/v8/sdk.js?v=',
    '/',
    '/v8/other.js',
  ])
    assert.match(
      (await refusal(html, CDN + path)) ?? 'let through',
      /no file of the page names/,
      path,
    )
  // The file is at the listed host itself, so that each of its words would lead there.
  const css = 'a,b{content:"s";font-family:F} @font-face{font-family:F;src:url(f.woff2)}'
  for (const path of ['/a', '/b', '/s', '/F', '/f/f.woff2'])
    assert.match(
      (await refusal(css, CDN + path, `${CDN}/site.css`)) ?? 'let through',
      /no file of the page names/,
      path,
    )
})

test('an address the file names whole loads, however the file writes it', async () => {
  const at = `${CDN}/v8/sdk.js?a=1&b=2`
  for (const html of [
    `<script src="${at}"></script>`,
    `<script src=${at}></script>`,
    `<script src='${at.replace('&', '&amp;')}#top'></script>`,
    `<script src="${at.replace('https:', '')}"></script>`,
    `<script type="module">import{a}from"${at}"</script>`,
    `<script type="importmap">{"imports":{"sdk":"${at.replaceAll('/', '\\/')}"}}</script>`,
    `<style>@font-face{src:url(${at})format("woff2")}</style>`,
  ])
    assert.equal(await refusal(html, at), null, html)
  for (const text of [
    '@import"sdk.js?a=1&b=2";',
    '@font-face{src:url( "sdk.js?a=1&b=2" )}',
    '@font-face{src:url(sdk.js?a=1&b=2#iefix)}',
    'src:url(../v8/sdk.js?a=1&b=2)',
    'src:url(/v8/sdk.js?a=1&b=2)',
    "import'./sdk.js?a=1&b=2'",
  ])
    assert.equal(await refusal(text, at, `${CDN}/v8/site.css`), null, text)
})
