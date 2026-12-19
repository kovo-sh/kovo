/**
 * Rung-1 (<1s, $0, pure) request-target extraction and id remapping beyond the URL's last-wins query record:
 *   a. `requestTargetsOf` keeps every value of a repeated query key and reads url-encoded form and
 *      `multipart/form-data` body fields (the kernel still judges every binding they feed);
 *   b. the stored-compute created-id remap matches an id however the render URL percent-encodes it;
 *   c. `adoptRecordedValue(res, before, { from: 'text', until })` over a markup body adopts the entity-decoded value a browser
 *      submits; a plain-text body keeps the literal span.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  adoptRecordedValue,
  newProveRoundBindings,
} from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  queryValuesOf,
  requestTargetsOf,
} from '../src/server/verify/coding-prove/prove-request-targets.ts'
import { remapCreatedIdUrl } from '../src/server/verify/coding-prove/prove-stored-created-id-remap.ts'

const ex = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
  exchangeId: 'page',
  seq: 1,
  origin: 'http://app.test',
  method: 'GET',
  path: '/items',
  pathAndQuery: '/items',
  query: {},
  rawRequestUrl: '/items',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: '{}',
  responseJson: {},
  actorPersona: 'owner',
  actorTenant: 'tenant-a',
  actorRole: 'member',
  credentialFingerprint: 'fp-o',
  usedHandles: [],
  ...over,
})

describe('a) request targets: repeated query keys, form and multipart body fields', () => {
  it('every value of a repeated query key is a target (the query record keeps one)', () => {
    const probe = ex({ pathAndQuery: '/items?id=a-17&id=b%2042#frag', query: { id: 'b 42' } })
    assert.deepEqual(queryValuesOf(probe), ['a-17', 'b 42'])
    const targets = requestTargetsOf(probe)
    assert.ok(targets.includes('a-17') && targets.includes('b 42'), targets.join(','))
  })

  it('url-encoded form and multipart/form-data body fields are targets', () => {
    const form = ex({
      method: 'POST',
      requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
      requestBody: 'item_id=f-91&item_id=f-92&note=x',
    })
    for (const v of ['f-91', 'f-92']) assert.ok(requestTargetsOf(form).includes(v), v)
    const boundary = 'b0undary'
    const multipart = ex({
      method: 'POST',
      requestHeaders: { 'content-type': `multipart/form-data; boundary=${boundary}` },
      requestBody:
        `--${boundary}\r\nContent-Disposition: form-data; name="item_id"\r\n\r\nm-33\r\n` +
        `--${boundary}--\r\n`,
    })
    assert.ok(requestTargetsOf(multipart).includes('m-33'))
  })
})

describe('b) created-id remap matches any percent-encoding of the id', () => {
  const swaps = [['a b/1', 'c d/2']] as const
  it('path segments and every query value remap whether encoded upper, lower or with + spaces', () => {
    assert.equal(
      remapCreatedIdUrl('http://o/r/a%20b%2f1?x=a+b%2F1&x=a%20b%2F1&y=keep#h', swaps),
      'http://o/r/c%20d%2F2?x=c%20d%2F2&x=c%20d%2F2&y=keep#h',
    )
  })
  it('a malformed escape and a substring never remap', () => {
    assert.equal(
      remapCreatedIdUrl('http://o/r/%E0%A4?x=xa b/1', swaps),
      'http://o/r/%E0%A4?x=xa b/1',
    )
  })
})

describe('c) adoptRecordedValue text spans over markup are entity-decoded', () => {
  const adopt = (contentType: string, body: string) =>
    adoptRecordedValue(
      newProveRoundBindings({}),
      [
        ex({
          responseHeaders: { 'content-type': contentType },
          responseBody: body,
          responseJson: undefined,
        }),
      ],
      'page',
      'data-slug="',
      { from: 'text', until: '"' },
      { maskMinted: t => t, resolveHandles: t => t, onCounter: () => undefined },
    )
  const BODY = '<a data-slug="r&amp;d&#x2F;q&#45;1">x</a>'
  it('an HTML attribute adopts the value the browser submits', () => {
    assert.equal(adopt('text/html; charset=utf-8', BODY), 'r&d/q-1')
    assert.equal(adopt('application/xhtml+xml', BODY), 'r&d/q-1')
  })
  it('a plain-text body keeps the literal span', () => {
    assert.equal(adopt('text/plain', BODY), 'r&amp;d&#x2F;q&#45;1')
  })
})
