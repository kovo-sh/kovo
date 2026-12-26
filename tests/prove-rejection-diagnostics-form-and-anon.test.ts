/**
 * Rejection trace `sent:[…]` keys for form-encoded writes: `application/x-www-form-urlencoded` and
 * `multipart/form-data` bodies (text and byte transports) list their field NAMES, never the field values, so a
 * rejected form POST no longer renders as an opaque `sent:[]`. JSON / non-form bodies keep their prior projection.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { type ProveWireBody } from '../src/server/verify/coding-prove/prove-http-body.ts'
import {
  type RecordedProveExchange,
  traceOf,
} from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { proveWireBodyRequestText } from '../src/server/verify/coding-prove/prove-recorded-wire-body.ts'
import { multipartWireOf } from './helpers/multipart-wire.ts'

const TOKEN_VALUE = 'kovo_tc_formfieldvalue_7f3a'

const base: RecordedProveExchange = {
  exchangeId: 'x1',
  seq: 1,
  origin: 'http://o',
  method: 'POST',
  path: '/notes',
  pathAndQuery: '/notes?draft=1',
  query: { draft: '1' },
  rawRequestUrl: '/notes?draft=1',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 422,
  responseHeaders: {},
  responseBody: '',
  responseJson: undefined,
  actorPersona: 'alice',
  actorTenant: 't-a',
  actorRole: 'member',
  credentialFingerprint: 'fa',
  usedHandles: [],
}

// Compile-time guard: no header plane of a recorded exchange stands in for another.
const _planeSwaps: RecordedProveExchange[] = [
  // @ts-expect-error resolved request headers are not the script's raw headers
  { ...base, rawRequestHeaders: base.requestHeaders },
  // @ts-expect-error raw script headers are not the resolved request headers
  { ...base, requestHeaders: base.rawRequestHeaders },
  // @ts-expect-error request headers are not the response headers
  { ...base, responseHeaders: base.requestHeaders },
]

const sentOf = (ex: RecordedProveExchange): string => {
  const [line] = traceOf(
    [ex],
    t => t,
    t => t,
  )
  assert.ok(line, 'one trace line per exchange')
  assert.ok(!line.includes(TOKEN_VALUE), 'field values never reach the trace line')
  return /\| sent:\[([^\]]*)\]/.exec(line)?.[1] ?? '<missing>'
}

describe('prove rejection trace: form field keys in sent:[…]', () => {
  it('url-encoded body lists every field name once (repeated fields collapse), never values', () => {
    const body = `title=Hello&tags=a&tags=b&_csrf=${TOKEN_VALUE}`
    const ex: RecordedProveExchange = {
      ...base,
      requestHeaders: { 'Content-Type': 'application/x-www-form-urlencoded; charset=utf-8' },
      rawRequestBody: body,
      requestBody: body,
    }
    assert.equal(sentOf(ex), 'draft,title,tags,_csrf')
  })

  it('a multipart wire body lists part names (file parts included)', () => {
    const built = multipartWireOf([
      { name: 'caption', value: TOKEN_VALUE },
      { name: 'upload', filename: 'a.txt', content: 'abc', contentType: 'text/plain' },
    ])
    const text = built.bytes.toString('utf8')
    const ex: RecordedProveExchange = {
      ...base,
      requestHeaders: { 'content-type': built.contentType },
      rawRequestBody: text,
      requestBody: text,
    }
    assert.equal(sentOf(ex), 'draft,caption,upload')
  })

  it('multipart framing is read only from a multipart or header-less body; unnamed or malformed parts add no key', () => {
    const named = `--b\r\nContent-Disposition: form-data; name="caption"\r\n\r\n${TOKEN_VALUE}\r\n`
    const unnamed = `--b\r\nContent-Type: text/plain\r\n\r\n${TOKEN_VALUE}\r\n`
    const sent = (requestBody: string, contentType?: string): string =>
      sentOf({
        ...base,
        requestHeaders: contentType === undefined ? {} : { 'content-type': contentType },
        requestBody,
      })
    const body = `${named}${unnamed}${named}--b--\r\n`
    assert.equal(sent(body, 'multipart/form-data; boundary=b'), 'draft,caption')
    assert.equal(sent(body), 'draft,caption')
    assert.equal(sent(body, 'text/plain'), 'draft')
    assert.equal(sent(named, 'multipart/form-data; boundary=b'), 'draft', 'unterminated envelope')
  })

  it('byte-transport multipart (no content-type header) lists its recorded part names', () => {
    const wire: ProveWireBody = {
      multipartParts: [
        { name: 'caption', value: TOKEN_VALUE },
        {
          name: 'upload',
          filename: 'a.bin',
          contentType: 'application/octet-stream',
          contentBase64: Buffer.from([0, 1, 2, 255]).toString('base64'),
        },
      ],
    }
    const ex: RecordedProveExchange = {
      ...base,
      requestBody: proveWireBodyRequestText(wire),
      wireRequestBody: wire,
    }
    assert.equal(sentOf(ex), 'draft,caption,upload')
  })

  it('JSON and non-form bodies keep their projection: object keys, scalars / raw text none', () => {
    const json = { ...base, requestBody: '{"name":"x"}', requestJson: { name: 'x' } }
    assert.equal(sentOf(json), 'draft,name')
    const unparsedJsonText = { ...base, query: {}, requestBody: `{"title":"${TOKEN_VALUE}"}` }
    assert.equal(sentOf(unparsedJsonText), '')
    const plain = {
      ...base,
      requestHeaders: { 'content-type': 'text/plain' },
      requestBody: TOKEN_VALUE,
    }
    assert.equal(sentOf(plain), 'draft')
  })
})
