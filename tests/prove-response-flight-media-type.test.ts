/**
 * Rung-1 (<5s, $0) prove response decode (`parseStructuredProveResponse`, the host-recorded `responseJson`): RSC Flight
 * rows decode ONLY under the `text/x-component` media type. A row-framed body served as `text/plain` or
 * `application/octet-stream` is opaque text, never content-sniffed into structured data.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { parseStructuredProveResponse } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'

const ROWS = '0:{"a":"$@1","f":"","b":"dev"}\n1:{"owner":"u-2","items":[1,2]}\n'

describe('prove response Flight decode is media-type gated', () => {
  it('a row-framed text/plain or octet-stream body yields no responseJson', () => {
    for (const type of ['text/plain', 'text/plain;charset=UTF-8', 'application/octet-stream']) {
      assert.equal(parseStructuredProveResponse(ROWS, { 'content-type': type }), undefined, type)
    }
    assert.equal(parseStructuredProveResponse(ROWS, {}), undefined, 'no content-type')
  })

  it('text/x-component still decodes the Flight data row', () => {
    assert.deepEqual(parseStructuredProveResponse(ROWS, { 'content-type': 'text/x-component' }), {
      owner: 'u-2',
      items: [1, 2],
    })
  })
})
