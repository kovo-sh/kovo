/**
 * Wire Codecs W1-B (Rung 1, < 5s, loopback stub only): the script-facing `kovo.http` / `user.fetch` response is a
 * standard Web Platform `Response` read surface (`status`, `ok`, `url`, fetch `Headers` reads, async `text()` /
 * `json()` / `bytes()` / `arrayBuffer()` with exact standard semantics: `json()` is `JSON.parse` and rejects with a
 * `SyntaxError` on a non-JSON body, never a polyglot XML / CSV decode); a read of a member the view lacks fails fast;
 * Fetch `BodyInit` byte carriers (`ArrayBuffer`, any `ArrayBufferView`) reach the wire byte-exact; a host mint handle is
 * byte-length-matched to its plaintext, so it substitutes in place inside a binary (non-UTF-8) body, and only a
 * substitution that would still change the byte length fails closed (`binary_substitution_length_mismatch`).
 * Response trailer fields (HTTP/1.1 chunked trailer section, HTTP/2 trailing HEADERS) are captured by the shared
 * capped reader (a real 127.0.0.1 HTTP/1.1 server), redacted by the broker like `respHeaders`, and read as `res.trailers`;
 * `te: trailers` (the one connection-specific field RFC 9113 §8.2.2 admits) rides HTTP/2.
 *
 * Defensive QA verification only: benign fixture requests against a stub transport; no real target is reached.
 */
import assert from 'node:assert/strict'
import { request } from 'node:http'
import type { ClientHttp2Stream } from 'node:http2'
import { PassThrough } from 'node:stream'
import { describe, test } from 'node:test'
import { h2RequestFieldAllowed } from '../src/server/core/http/hop-by-hop.ts'
import {
  type CappedResponseBody,
  readCappedResponseBody,
} from '../src/server/boundary/egress/gateway-http1.ts'
import {
  brokerTrailerProjection,
  responseTrailersOf,
} from '../src/server/boundary/transport/broker-response-custody.ts'
import {
  collectH2Body,
  h2Headers,
  watchH2EndStream,
} from '../src/server/boundary/transport/transport-h2.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import type { RuntimeHttpResponse } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { failureOf, valueOf } from './helpers/result-arms.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-misuse.ts'
import {
  mapProveWireBodyText,
  swapWireBodyText,
} from '../src/server/verify/coding-prove/prove-recorded-wire-body.ts'
import { findHandleSpans } from '../src/server/verify/coding-prove/prove-handle-subst.ts'
import { mintHandle } from '../src/server/verify/coding-prove/prove-host-mints-nonauthz.ts'
import { assertNoForgedMintHandle } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import {
  bodyTruncatedMark,
  frameProveHttpResponse,
} from '../src/server/verify/coding-prove/prove-web-response.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:9'
const PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0xff, 0xfe, 0x80])

interface SentRequest {
  readonly method: string
  readonly path: string
  readonly body: string | undefined
  readonly bodyBase64: string | undefined
}

function stubHost(respond: (path: string) => RuntimeHttpResponse) {
  const sent: SentRequest[] = []
  const send = async (
    _persona: string | null,
    req: { method: string; url: string; body?: string; bodyBase64?: string },
  ) => {
    const path = new URL(req.url).pathname
    sent.push({ method: req.method, path, body: req.body, bodyBase64: req.bodyBase64 })
    return respond(path)
  }
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'web-response',
    targetOrigin: ORIGIN,
    personas: attestedPersonas([
      { id: 'alice', tenant: 't1', role: 'user', authenticated: true, routingHeaders: {} },
    ]),
    send,
  })
  return { host, sent }
}

const ROUTES: Record<string, RuntimeHttpResponse> = {
  '/json': {
    status: 200,
    headers: { 'Content-Type': 'application/json', 'Set-Cookie': 'a=1; Path=/\nb=2', ETag: '"v1"' },
    body: '{"id":7,"name":"n"}',
  },
  '/xml': {
    status: 403,
    headers: { 'content-type': 'application/xml' },
    body: '<r><id>7</id></r>',
  },
  '/png': {
    status: 200,
    headers: { 'content-type': 'image/png' },
    body: PNG.toString('latin1'),
    binaryCustody: { bodyBase64: PNG.toString('base64'), truncated: false },
  },
  '/cut': {
    status: 200,
    headers: { ...bodyTruncatedMark({ bodyTruncated: true }) },
    body: '{"a":',
  },
  '/trailed': {
    status: 200,
    headers: { 'content-type': 'application/grpc' },
    body: '',
    trailers: { 'grpc-status': '0', 'grpc-message': 'OK', 'Server-Timing': 'db;dur=4' },
  },
}
const respond = (path: string): RuntimeHttpResponse =>
  ROUTES[path] ?? { status: 404, headers: {}, body: '' }

describe('user.fetch responses are a Web Platform Response', () => {
  test('status / ok / url / headers.get / getSetCookie and the async text() / json() readers', async () => {
    const { host } = stubHost(respond)
    const out = await host.runExploreScript({
      script: `
        const r = await kovo.user('alice').fetch('/json')
        const body = await r.json()
        return [r.status, r.ok, r.url, r.headers.get('ETAG'), r.headers.has('etag'), r.headers.getSetCookie(),
          await r.text(), body.id, await r.text() === await r.text(), r.bodyTruncated, typeof r.exchangeId]
      `,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.deepEqual(out.returnValue, [
      200,
      true,
      `${ORIGIN}/json`,
      '"v1"',
      true,
      ['a=1; Path=/', 'b=2'],
      '{"id":7,"name":"n"}',
      7,
      true,
      false,
      'string',
    ])
  })

  test('json() is JSON.parse: a non-JSON body (XML included) rejects with a SyntaxError, never a polyglot decode', async () => {
    const { host } = stubHost(respond)
    const out = await host.runExploreScript({
      script: `
        const x = await kovo.user('alice').fetch('/xml')
        let parsed = 'unset'
        try { parsed = await x.json() } catch (e) { parsed = e.name }
        const doc = new DOMParser().parseFromString(await x.text(), 'text/xml')
        const cut = await kovo.user('alice').fetch('/cut')
        let cutJson = 'unset'
        try { cutJson = await cut.json() } catch (e) { cutJson = e.name }
        return [x.ok, parsed, doc.querySelector('id').textContent, cut.bodyTruncated, cutJson]
      `,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.deepEqual(out.returnValue, [false, 'SyntaxError', '7', true, 'SyntaxError'])
  })

  test('bytes() / arrayBuffer() return the broker raw bytes byte-exact', async () => {
    const { host } = stubHost(respond)
    const out = await host.runExploreScript({
      script: `
        const r = await kovo.user('alice').fetch('/png')
        const bytes = await r.bytes()
        const buf = await r.arrayBuffer()
        return [bytes instanceof Uint8Array, Array.from(bytes), buf instanceof ArrayBuffer, buf.byteLength]
      `,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.deepEqual(out.returnValue, [true, [...PNG], true, PNG.length])
  })

  test('a read of a removed non-standard member fails fast with the view shape', async () => {
    const { host } = stubHost(respond)
    for (const member of ['location', 'cookies', 'header', 'match']) {
      const out = await host.runExploreScript({
        script: `const r = await kovo.user('alice').fetch('/json')\nreturn r['${member}']`,
      })
      assert.equal(out.ok, false, member)
      assert.match(JSON.stringify(out.error), new RegExp(`no member \\\\"${member}\\\\"`), member)
      assert.match(JSON.stringify(out.error), /r\.text\(\)/, member)
    }
  })

  test('frameProveHttpResponse scrubs minted plaintext out of headers, URL and binary bytes alike', async () => {
    const secret = 'kovo_tc_0123456789abcdef'
    const handle = '__KOVO_MINT_0123456789abcdef__'
    const scrub = (t: string) => t.replaceAll(secret, handle)
    const raw = Buffer.concat([PNG, Buffer.from(secret, 'latin1')])
    const view = frameProveHttpResponse(
      {
        method: 'GET',
        status: 302,
        origin: ORIGIN,
        pathAndQuery: `/r?t=${secret}`,
        responseHeaders: { Location: `/next?t=${secret}` },
        exchangeId: 'ex-1',
        binaryCustody: { bodyBase64: raw.toString('base64'), truncated: false },
      },
      '',
      scrub,
    )
    assert.equal(view.url, `${ORIGIN}/r?t=${handle}`)
    assert.equal(view.headers.get('location'), `/next?t=${handle}`)
    const bytes = Buffer.from(await view.bytes())
    assert.ok(bytes.subarray(0, PNG.length).equals(PNG), 'non-secret bytes stay byte-exact')
    assert.equal(bytes.subarray(PNG.length).toString('latin1'), handle)
    assert.equal(
      bytes.includes(Buffer.from(secret)),
      false,
      'the plaintext never reaches the script',
    )
  })
})

describe('Fetch BodyInit byte carriers and the binary substitution guard', () => {
  test('ArrayBuffer and non-Uint8Array views are sent byte-exact on a byte transport', async () => {
    const { host, sent } = stubHost(respond)
    const out = await host.runExploreScript({
      script: `
        const bytes = new Uint8Array([${[...PNG].join(',')}])
        await kovo.user('alice').fetch('/up-a', { method: 'POST', body: bytes.buffer })
        await kovo.user('alice').fetch('/up-b', { method: 'POST', body: new DataView(bytes.buffer, 2, 4) })
        return 'sent'
      `,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const [a, b] = sent
    assert.equal(Buffer.from(a!.bodyBase64 ?? '', 'base64').equals(PNG), true)
    assert.equal(Buffer.from(b!.bodyBase64 ?? '', 'base64').equals(PNG.subarray(2, 6)), true)
  })

  test('a same-length substitution keeps every other byte exact; a length change fails closed', () => {
    const handle = '__KOVO_MINT_0123456789abcdef__'
    const body = Buffer.concat([PNG, Buffer.from(handle, 'latin1'), PNG])
    const same = 'X'.repeat(handle.length)
    const mapped = valueOf(
      swapWireBodyText({ bodyBase64: body.toString('base64') }, t => t.replaceAll(handle, same)),
    )
    const out = Buffer.from(mapped.bodyBase64 ?? '', 'base64')
    assert.ok(out.equals(Buffer.concat([PNG, Buffer.from(same), PNG])))
    const longer = swapWireBodyText({ bodyBase64: body.toString('base64') }, t =>
      t.replaceAll(handle, `kovo_tc_${'a'.repeat(32)}`),
    )
    assert.equal(failureOf(longer).reasonCode, 'binary_substitution_length_mismatch')
    // The request a script wrote: the same failure, thrown into the script with its code, text and usage.
    const { message } = failureOf(longer)
    assert.throws(
      () =>
        mapProveWireBodyText({ bodyBase64: body.toString('base64') }, t =>
          t.replaceAll(handle, `kovo_tc_${'a'.repeat(32)}`),
        ),
      (e: unknown) =>
        e instanceof ProveSandboxApiMisuseError &&
        e.reasonCode === 'binary_substitution_length_mismatch' &&
        e.message.startsWith(`user.fetch: ${message}. Usage: user.fetch(`),
    )
    // A UTF-8 body re-encodes freely (no byte layout to preserve).
    const text = valueOf(
      swapWireBodyText({ bodyBase64: Buffer.from(`id=${handle}`).toString('base64') }, t =>
        t.replaceAll(handle, 'v'),
      ),
    )
    assert.equal(Buffer.from(text.bodyBase64 ?? '', 'base64').toString('utf8'), 'id=v')
  })

  test('mint handles are byte-length-matched to their plaintext (short plaintexts keep the minimum handle)', () => {
    for (const plaintext of [
      `kovo_tc_${'a'.repeat(32)}`,
      'http://127.0.0.1:4100/r/kovo-canary-' + 'b'.repeat(32),
    ]) {
      const handle = mintHandle(plaintext)
      assert.equal(handle.length, Buffer.byteLength(plaintext))
      assert.deepEqual(findHandleSpans(`x${handle}y`), [
        { handle, start: 1, end: 1 + handle.length },
      ])
      assert.doesNotThrow(() => assertNoForgedMintHandle(handle, 'url'))
    }
    assert.match(mintHandle('5'), /^__KOVO_MINT_[0-9a-f]{16}__$/)
    assert.notEqual(mintHandle('abc'), mintHandle('abc'))
  })

  test('a live binary body carrying a length-matched mint handle substitutes in place, byte-exact', async () => {
    const { host, sent } = stubHost(respond)
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `
        const canary = kovo.mint('victimCanary')
        const head = new Uint8Array([${[...PNG].join(',')}])
        const tail = new TextEncoder().encode(canary)
        const body = new Uint8Array(head.length + tail.length)
        body.set(head, 0)
        body.set(tail, head.length)
        await kovo.probe(() => kovo.user('alice').fetch('/up', { method: 'POST', body }))
      `,
    })
    assert.notEqual(out.reasonCode, 'binary_substitution_length_mismatch', out.hint ?? '')
    const up = sent.find(r => r.path === '/up')
    assert.ok(up?.bodyBase64, JSON.stringify(out))
    const wire = Buffer.from(up.bodyBase64, 'base64')
    assert.ok(wire.subarray(0, PNG.length).equals(PNG), 'every non-handle byte stays exact')
    assert.match(wire.subarray(PNG.length).toString('latin1'), /^kovo_tc_[0-9a-f]{32}$/)
  })
})

const GET_200 = { method: 'GET', status: 200 }

describe('response trailers (H1 chunked trailer section / H2 trailing HEADERS)', () => {
  test('the shared capped reader settles HTTP/1.1 chunked trailers from a real 127.0.0.1 server', async t => {
    const { port } = await listenDisposable(t, (_req, res) => {
      res.writeHead(200, { 'content-type': 'text/plain', trailer: 'x-checksum' })
      res.write('hello ')
      res.addTrailers({ 'X-Checksum': 'sha256=abc' })
      res.end('world')
    })
    const read = await new Promise<CappedResponseBody>((resolve, reject) => {
      let done = false
      request({ host: '127.0.0.1', port, path: '/', agent: false }, res => {
        readCappedResponseBody({
          wire: res,
          exchange: GET_200,
          headers: res.headers,
          cap: 1024,
          wholeBodyMaxBytes: null,
          label: 'loopback H1',
          isDone: () => done,
          wireComplete: () => res.complete,
          cancelWire: () => res.destroy(),
          trailers: () => res.trailers,
          settle: body => {
            done = true
            resolve(body)
          },
          fail: reject,
        })
      })
        .on('error', reject)
        .end()
    })
    assert.equal(read.body, 'hello world')
    assert.deepEqual({ ...read.trailers }, { 'x-checksum': 'sha256=abc' })
  })

  test('collectH2Body settles the trailing HEADERS frame; a cut body never claims trailers', async () => {
    const stream = Object.assign(new PassThrough(), { close: () => {} })
    const h2 = stream as unknown as ClientHttp2Stream
    const pending = collectH2Body(h2, watchH2EndStream(h2), GET_200, {}, 1024, null)
    stream.emit('trailers', { 'grpc-status': '0' })
    stream.end('payload')
    const read = await pending
    assert.equal(read.body, 'payload')
    assert.deepEqual({ ...read.trailers }, { 'grpc-status': '0' })
    const cut = Object.assign(new PassThrough(), { close: () => {} })
    const cutH2 = cut as unknown as ClientHttp2Stream
    const cutRead = collectH2Body(cutH2, watchH2EndStream(cutH2), GET_200, {}, 4, null)
    cut.emit('trailers', { 'grpc-status': '0' })
    cut.write('payload')
    const truncated = await cutRead
    assert.equal(truncated.bodyTruncated, true)
    assert.deepEqual({ ...truncated.trailers }, {})
    const out = h2Headers(new URL('http://127.0.0.1:9/svc'), 'POST', {
      te: 'trailers',
      connection: 'x',
    })
    assert.equal(out['te'], 'trailers')
    assert.equal(out['connection'], undefined)
  })

  test('te rides HTTP/2 only as te: trailers; every other connection-specific field stays stripped', () => {
    assert.equal(h2RequestFieldAllowed('te', ' Trailers '), true)
    assert.equal(h2RequestFieldAllowed('te', 'gzip, trailers'), false)
    assert.equal(h2RequestFieldAllowed('transfer-encoding', 'chunked'), false)
    assert.equal(h2RequestFieldAllowed('host', 'a'), false)
    assert.equal(h2RequestFieldAllowed('accept', '*/*'), true)
  })

  test('the broker redacts trailer values like respHeaders and projects them onto the runtime response', () => {
    const secret = 'sess_0123456789abcdef'
    const projected = brokerTrailerProjection(
      { 'X-Session-Echo': secret, 'grpc-status': '0', ':status': '200' },
      [{ value: secret, placeholder: '[SESSION]' }],
    )
    assert.equal(
      JSON.stringify(projected).includes(secret),
      false,
      'a secret never survives in a trailer',
    )
    assert.equal(projected.respTrailers?.['grpc-status'], '0')
    assert.equal(Object.keys(projected.respTrailers ?? {}).includes(':status'), false)
    assert.deepEqual(brokerTrailerProjection({}, []), {})
    assert.deepEqual(responseTrailersOf({}), {})
    assert.deepEqual(responseTrailersOf(projected).trailers, projected.respTrailers)
  })

  test('scripts read res.trailers with the fetch Headers reads; minted plaintext is scrubbed', async () => {
    const { host } = stubHost(respond)
    const out = await host.runExploreScript({
      script: `
        const r = await kovo.user('alice').fetch('/trailed', { headers: { te: 'trailers' } })
        const none = await kovo.user('alice').fetch('/json')
        return [r.trailers.get('GRPC-STATUS'), r.trailers.has('server-timing'), r.trailers.keys().length,
          none.trailers.keys().length, none.trailers.get('grpc-status')]
      `,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.deepEqual(out.returnValue, ['0', true, 3, 0, null])
    const secret = 'kovo_tc_0123456789abcdef'
    const handle = '__KOVO_MINT_0123456789abcdef__'
    const view = frameProveHttpResponse(
      {
        method: 'GET',
        status: 200,
        origin: ORIGIN,
        pathAndQuery: '/t',
        responseHeaders: {},
        responseTrailers: { 'x-echo': `v=${secret}` },
        exchangeId: 'ex-2',
      },
      '',
      t => t.replaceAll(secret, handle),
    )
    assert.equal(view.trailers.get('x-echo'), `v=${handle}`)
  })
})
