/**
 * Broker CSRF carrier contracts (C99 M5):
 * 1. A RAW `multipart/form-data` body (binary upload, no structured `multipartParts`) gets the CSRF part spliced in
 *    byte-for-byte via the shared RFC 2046 decoder; an undecodable envelope is left untouched (fail closed).
 * 2. An `HttpOnly` cookie (Auth.js `__Host-authjs.csrf-token` `token|hash`) is never a CSRF header token, even when
 *    a browser request happens to carry its value; a non-`HttpOnly` cookie the page's own JS echoes is learned, and
 *    never from a broker / agent replay.
 * 3. A JSON body's bare `_token` (bearer-shaped) never becomes an anti-forgery token; ambiguous keys fail closed.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  captureJarCookiesAndCsrf,
  type JarCaptureHost,
  type JarCaptureOpts,
  type JarCsrfWrite,
  learnBrowserEchoedCsrf,
} from '../src/server/boundary/transport/broker-exchange-cookie-stage.ts'
import type { SessionJar, StoredCsrfToken } from '../src/server/boundary/transport/broker-jar.ts'
import {
  bindCsrfCarrier,
  type CsrfCarrierEvent,
  type CsrfCarrierHop,
} from '../src/server/boundary/transport/broker-jar-csrf.ts'
import { extractCsrfFromBody } from '../src/server/core/http/csrf-extract.ts'
import { decodeMultipartEnvelope } from '../src/server/protocol/operation-ir.ts'

const ORIGIN = 'https://app.test'

function makeJar(): SessionJar {
  return {
    ...{ jarKey: 'jk', assignmentKey: 'ak', runId: 'default', assignmentId: 'a1', role: 'probe' },
    ...{ session: 's1', scopeRevision: 0, cookies: new Map(), csrfTokens: new Map() },
    ...{ csrfWorkers: null, csrfWorker: null, roundBaseKey: null },
    ...{ browserEchoedCsrfValues: new Map(), secretSlots: new Map() },
    ...{ lifecycle: { kind: 'live' }, lastUsedAt: Date.now() },
  }
}

function captureHost(): JarCaptureHost & {
  writes: Array<{ mapKey: string; token: JarCsrfWrite }>
} {
  const writes: Array<{ mapKey: string; token: JarCsrfWrite }> = []
  return {
    writes,
    maxCookiesPerJar: 32,
    decodeToken: raw => decodeURIComponent(raw),
    releaseSlot: () => undefined,
    bindSlot: () => true,
    writeCsrf: (jar, mapKey, token) => {
      writes.push({ mapKey, token })
      const stored: StoredCsrfToken = { ...token, updatedAt: Date.now(), generation: writes.length }
      jar.csrfTokens.set(mapKey, stored)
      return stored
    },
  }
}

const captureOpts = (): JarCaptureOpts => ({
  wasMutating: false,
  retiredSecrets: [],
  transientSecrets: [],
})

describe('raw multipart CSRF splice', () => {
  const BOUNDARY = 'kovoBoundary7MA4YWxk'
  // PNG signature + bytes that are invalid UTF-8 (0x80-0xff, NUL): must survive the splice verbatim.
  const png = Buffer.from([
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0xff, 0xfe, 0x80, 0xc3,
  ])
  const rawBody = (closed: boolean): Buffer =>
    Buffer.concat([
      Buffer.from(
        `--${BOUNDARY}\r\nContent-Disposition: form-data; name="avatar"; filename="a.png"\r\n` +
          'Content-Type: image/png\r\n\r\n',
        'latin1',
      ),
      png,
      Buffer.from(closed ? `\r\n--${BOUNDARY}--\r\n` : `\r\n`, 'latin1'),
    ])

  function hopFor(body: Buffer): { hop: CsrfCarrierHop; jar: SessionJar } {
    const jar = makeJar()
    jar.csrfTokens.set(`${ORIGIN}\0/`, {
      ...{ value: 'tok-abc123', sourceKind: 'meta', detectedName: 'csrf-token' },
      updatedAt: Date.now(),
    })
    const hop: CsrfCarrierHop = {
      ...{ jar, url: new URL(`${ORIGIN}/upload`), method: 'POST', bind: true, crossOrigin: false },
      callerHeaders: {},
      outboundHeaders: { 'content-type': `multipart/form-data; boundary=${BOUNDARY}` },
      ...{ vaultHeaderNames: [], vaultCookies: new Map(), outgoingCookies: new Map() },
      ...{ body, multipartParts: undefined },
    }
    return { hop, jar }
  }

  function ports(events: CsrfCarrierEvent[]) {
    return {
      decodeToken: (raw: string) => raw,
      registerSecret: () => undefined,
      emit: (kind: CsrfCarrierEvent) => void events.push(kind),
    }
  }

  it('splices the CSRF part into a binary PNG upload, every original byte verbatim', () => {
    const events: CsrfCarrierEvent[] = []
    const original = rawBody(true)
    const { hop } = hopFor(original)
    const bound = bindCsrfCarrier(hop, ports(events))
    assert.ok(Buffer.isBuffer(bound.body), 'a Buffer body stays a Buffer')
    const out = bound.body as Buffer
    assert.ok(out.indexOf(png) >= 0, 'PNG bytes survive unmodified')
    const env = decodeMultipartEnvelope(hop.outboundHeaders['content-type'], out.toString('latin1'))
    assert.ok(env, 'spliced body re-decodes')
    assert.deepEqual(
      env.parts.map(p => [p.name, p.name === 'csrf-token' ? p.rawBody : null]),
      [
        ['avatar', null],
        ['csrf-token', 'tok-abc123'],
      ],
    )
    assert.equal(env.parts[0]!.rawBody, png.toString('latin1'))
    assert.deepEqual(events, ['broker.csrf.raw_multipart_bound'])
    assert.equal(bound.injectedHeaderName, 'x-csrf-token')
  })

  it('leaves an undecodable envelope byte-identical and emits multipart_undecodable', () => {
    const events: CsrfCarrierEvent[] = []
    const original = rawBody(false)
    const bound = bindCsrfCarrier(hopFor(original).hop, ports(events))
    assert.equal(bound.body, original)
    assert.deepEqual(events, ['broker.csrf.multipart_undecodable'])
  })

  it('never re-adds a field the caller already encoded', () => {
    const events: CsrfCarrierEvent[] = []
    const withField = Buffer.from(
      `--${BOUNDARY}\r\nContent-Disposition: form-data; name="csrf-token"\r\n\r\nmine\r\n--${BOUNDARY}--\r\n`,
    )
    const bound = bindCsrfCarrier(hopFor(withField).hop, ports(events))
    assert.equal(bound.body, withField)
    assert.deepEqual(events, [])
  })
})

describe('HttpOnly cookies are never CSRF header tokens', () => {
  const url = new URL(`${ORIGIN}/api/auth/session`)
  const authJsCookie = `__Host-authjs.csrf-token=${encodeURIComponent('a1b2c3|deadbeefhash')}`

  it('does not store an Auth.js HttpOnly token|hash cookie (or an HttpOnly csrf_token) as custody', () => {
    const jar = makeJar(),
      host = captureHost()
    const headers = {
      'set-cookie': [
        `${authJsCookie}; Path=/; HttpOnly; Secure; SameSite=Lax`,
        'csrf_token=srv-secret-1; Path=/; HttpOnly; Secure',
      ],
    }
    captureJarCookiesAndCsrf(
      host,
      jar,
      url,
      { status: 200, headers },
      { mediaType: 'text/plain', text: '' },
      undefined,
      captureOpts(),
    )
    assert.equal(jar.cookies.size, 2, 'both cookies still ride the jar')
    assert.deepEqual(host.writes, [], 'neither becomes a CSRF token')
  })

  it('a browser request echoing an HttpOnly value teaches nothing', () => {
    const jar = makeJar(),
      host = captureHost()
    const headers = { 'set-cookie': [`${authJsCookie}; Path=/; HttpOnly; Secure`] }
    captureJarCookiesAndCsrf(
      host,
      jar,
      url,
      { status: 200, headers },
      { mediaType: 'text/plain', text: '' },
      undefined,
      captureOpts(),
    )
    const learned = learnBrowserEchoedCsrf(
      host,
      {
        ...{ jar, url: new URL(`${ORIGIN}/api/items`), method: 'POST', crossOrigin: false },
        initiator: { kind: 'app_js', resourceType: 'fetch' },
        callerHeaders: { 'x-csrf-token': 'a1b2c3|deadbeefhash' },
      },
      captureOpts(),
    )
    assert.equal(learned, 0)
    assert.equal(jar.browserEchoedCsrfValues.size, 0)
    assert.deepEqual(host.writes, [])
  })

  it('learns a non-HttpOnly cookie the page JS echoes, only from app-JS requests', () => {
    const jar = makeJar(),
      host = captureHost()
    const headers = { 'set-cookie': ['app-guard=g-v1; Path=/; Secure', 'theme=dark; Path=/'] }
    captureJarCookiesAndCsrf(
      host,
      jar,
      url,
      { status: 200, headers },
      { mediaType: 'text/plain', text: '' },
      undefined,
      captureOpts(),
    )
    assert.equal(host.writes.length, 0, 'no name bootstrap hit')
    const hop = {
      ...{ jar, url: new URL(`${ORIGIN}/api/items`), method: 'POST', crossOrigin: false },
      callerHeaders: { 'X-App-Guard': 'g-v1', authorization: 'g-v1' },
    }
    assert.equal(learnBrowserEchoedCsrf(host, { ...hop, initiator: undefined }, captureOpts()), 0)
    const initiator = { kind: 'app_js', resourceType: 'xhr' } as const
    assert.equal(learnBrowserEchoedCsrf(host, { ...hop, initiator }, captureOpts()), 1)
    assert.equal(jar.browserEchoedCsrfValues.get(`${ORIGIN}\0app-guard`), 'x-app-guard')
    // The next rotation of that cookie lands as header custody under the learned name.
    host.writes.length = 0
    const rotate = { 'set-cookie': ['app-guard=g-v2; Path=/; Secure'] }
    captureJarCookiesAndCsrf(
      host,
      jar,
      url,
      { status: 200, headers: rotate },
      { mediaType: 'text/plain', text: '' },
      undefined,
      captureOpts(),
    )
    assert.deepEqual(
      host.writes.map(w => w.token),
      [{ value: 'g-v2', sourceKind: 'header', detectedName: 'x-app-guard' }],
    )
  })
})

describe('JSON anti-forgery key canonicalization', () => {
  it('never harvests a bare _token (bearer-shaped) as a CSRF token', () => {
    const bearer = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln'
    assert.equal(extractCsrfFromBody('application/json', JSON.stringify({ _token: bearer })), null)
    assert.equal(
      extractCsrfFromBody('application/json', JSON.stringify({ data: { _token: bearer } })),
      null,
    )
    assert.deepEqual(
      extractCsrfFromBody('application/json', JSON.stringify({ _token: bearer, csrfToken: 'c1' })),
      { value: 'c1', sourceKind: 'json', detectedName: 'csrfToken' },
    )
  })

  it('canonicalizes framework spellings and fails closed on conflicting keys', () => {
    assert.deepEqual(
      extractCsrfFromBody('application/json', JSON.stringify({ authenticity_token: 'r1' })),
      { value: 'r1', sourceKind: 'json', detectedName: 'authenticity_token' },
    )
    assert.equal(
      extractCsrfFromBody('application/json', JSON.stringify({ csrf_token: 'a', xsrfToken: 'b' })),
      null,
    )
  })
})
