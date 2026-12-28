/**
 * Rung-1 (<1s, $0, pure) `csrf_bypass` token-carrier custody beyond url-encoded forms and quoted hidden inputs:
 *   a. a `multipart/form-data` control presents its token in a named part: the probe that drops it is `missing`, the
 *      probe that keeps it is `valid` (no longer an opaque body that never labels);
 *   b. an entity-encoded markup attribute attests the decoded value a browser submits;
 *   c. an inline `<script>` literal or JSON data block issues the token a JS client presents in a custom header;
 *   d. a response-header-issued token attests only under the SAME request header name (an echoed response header in
 *      another carrier never makes a candidate: custody gap).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { csrfTokenStateOf } from '../src/server/verify/coding-prove/prove-csrf-token-carrier.ts'
import { requestJsonOf } from '../src/server/verify/coding-prove/prove-csrf-request-view.ts'

const TOKEN = 'a41f0c9e7d2b5836e1c4+Zq/8='
const CANARY = 'cnry_7b1e0c'
const BOUNDARY = 'kovoBoundary7f3'

const multipart = (fields: Readonly<Record<string, string>>): string =>
  Object.entries(fields)
    .map(([k, v]) => `--${BOUNDARY}\r\nContent-Disposition: form-data; name="${k}"\r\n\r\n${v}\r\n`)
    .join('') + `--${BOUNDARY}--\r\n`

interface ExOpts {
  readonly html?: string
  readonly body?: string
  readonly contentType?: string
  readonly headers?: Readonly<Record<string, string>>
  readonly responseHeaders?: Readonly<Record<string, string>>
}
const ex = (seq: number, o: ExOpts) => ({
  exchangeId: `ex-${seq}`,
  seq,
  method: o.body === undefined ? 'GET' : 'POST',
  pathAndQuery: '/profile',
  query: {},
  requestHeaders: {
    cookie: 'sid=s1',
    ...(o.contentType === undefined ? {} : { 'content-type': o.contentType }),
    ...o.headers,
  },
  requestBody: o.body ?? '',
  requestJson: undefined,
  status: 200,
  responseHeaders: {
    ...(o.html === undefined ? {} : { 'content-type': 'text/html' }),
    ...o.responseHeaders,
  },
  responseBody: o.html ?? '',
  responseJson: undefined,
  actorPersona: 'alice',
  // Broker-attested csrf:'omit' hop: only the script's own carriers ride the wire.
  wireRequest: { hostAddedHeaders: [], csrf: 'not_bound' },
})

const label = (
  issuer: ReturnType<typeof ex>,
  control: ReturnType<typeof ex>,
  probe: ReturnType<typeof ex>,
) =>
  csrfTokenStateOf({
    armOf: ex => ex as never,
    state: { exchanges: [issuer, control, probe] } as never,
    control: control as never,
    probe: probe as never,
    canary: CANARY,
    resourceData: [] as never,
  })

const MP = `multipart/form-data; boundary=${BOUNDARY}`
const hiddenInput = (value: string) =>
  `<html><body><form method="post"><input type="hidden" name="authenticity" value="${value}"></form></body></html>`

describe('a) multipart/form-data token carriers', () => {
  const issuer = ex(1, { html: hiddenInput(TOKEN) })
  const control = ex(2, {
    contentType: MP,
    body: multipart({ authenticity: TOKEN, bio: 'hello' }),
  })

  it('decodes header-declared multipart named parts (repeated names keep every value)', () => {
    const body = multipart({ a: '1', b: 'x' }).replace(
      `--${BOUNDARY}--`,
      `--${BOUNDARY}\r\nContent-Disposition: form-data; name="a"\r\n\r\n2\r\n--${BOUNDARY}--`,
    )
    assert.deepEqual(
      requestJsonOf({
        requestJson: undefined,
        requestBody: body,
        requestHeaders: { 'Content-Type': MP },
      }),
      Object.assign(Object.create(null), { a: ['1', '2'], b: 'x' }),
    )
    // No declared boundary: opaque, never a partial field set.
    assert.equal(
      requestJsonOf({
        requestJson: undefined,
        requestBody: body,
        requestHeaders: { 'content-type': 'multipart/form-data' },
      }),
      undefined,
    )
  })

  it('a multipart probe that drops the token is missing; one that keeps it is valid', () => {
    const dropped = ex(3, { contentType: MP, body: multipart({ bio: CANARY }) })
    assert.equal(label(issuer, control, dropped), 'missing')
    const kept = ex(3, { contentType: MP, body: multipart({ authenticity: TOKEN, bio: CANARY }) })
    assert.equal(label(issuer, control, kept), 'valid')
  })
})

describe('b) entity-encoded markup attributes attest the decoded value', () => {
  it('a value rendered as &#x2B; / &#x2F; / &#61; is the token the browser submits', () => {
    const encoded = TOKEN.replace('+', '&#x2B;').replace('/', '&#x2F;').replace('=', '&#61;')
    const issuer = ex(1, { html: hiddenInput(encoded) })
    const control = ex(2, {
      contentType: 'application/x-www-form-urlencoded',
      body: `authenticity=${encodeURIComponent(TOKEN)}&bio=hello`,
    })
    const probe = ex(3, { contentType: 'application/x-www-form-urlencoded', body: `bio=${CANARY}` })
    assert.equal(label(issuer, control, probe), 'missing')
  })
})

describe('c) inline script issuance feeds a custom request header carrier', () => {
  const json = (headers: Readonly<Record<string, string>>, body: string) =>
    ex(2, { contentType: 'application/json', body, headers })
  for (const [name, page] of [
    [
      'script literal',
      `<html><script>window.appConfig = { antiForgery: "${TOKEN.replace('/', '\\/')}" };</script></html>`,
    ],
    [
      'JSON data block',
      `<html><script type="application/json" id="boot">{"session":{"anti":"${TOKEN}"}}</script></html>`,
    ],
  ] as const) {
    it(`${name}: the probe dropping the header is missing, keeping it is valid`, () => {
      const issuer = ex(1, { html: page })
      const control = json({ 'x-anti-forgery': TOKEN }, '{"bio":"hello"}')
      assert.equal(
        label(
          issuer,
          control,
          ex(3, { contentType: 'application/json', body: `{"bio":"${CANARY}"}` }),
        ),
        'missing',
      )
      const kept = ex(3, {
        contentType: 'application/json',
        body: `{"bio":"${CANARY}"}`,
        headers: { 'x-anti-forgery': TOKEN },
      })
      assert.equal(label(issuer, control, kept), 'valid')
    })
  }
})

describe('d) response-header issuance attests only under the same request header name', () => {
  const issuer = ex(1, { responseHeaders: { 'x-anti-forgery': TOKEN, 'x-request-id': 'r-77c1' } })
  const probe = ex(3, { contentType: 'application/json', body: `{"bio":"${CANARY}"}` })

  it('echoed under the same header name: a candidate (the dropping probe is missing)', () => {
    const control = ex(2, {
      contentType: 'application/json',
      body: '{"bio":"hello"}',
      headers: { 'x-anti-forgery': TOKEN },
    })
    assert.equal(label(issuer, control, probe), 'missing')
  })

  it('a response header value in another carrier never attests (custody gap)', () => {
    const control = ex(2, {
      contentType: 'application/json',
      body: '{"bio":"hello","trace":"r-77c1"}',
    })
    assert.equal(label(issuer, control, probe), null)
  })
})
