/**
 * Request representation facts are parsed once through the shared case-insensitive header read: admission and the
 * approval judge agree on `Content-Encoding` / multipart classification regardless of header-name casing, a single
 * `identity` token is the only uncompressed coding (fail-closed on `identity, identity`), and an empty or
 * quoted-empty multipart `boundary` is malformed. Pure, in-process.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { requestRepresentationFacts } from '../src/server/core/http/representation-facts.ts'
import {
  detectMultipartRequest,
  hasCompressedContentEncoding,
} from '../src/server/boundary/transport/approval-judge-request-shape.ts'
import {
  classifyRequestMutation,
  inspectJsonRpcPayload,
} from '../src/server/boundary/transport/request-admission-mutation.ts'

const ENCODING_NAMES = ['Content-Encoding', 'content-encoding', 'CONTENT-ENCODING'] as const
const TYPE_NAMES = ['Content-Type', 'content-type', 'CONTENT-TYPE'] as const

describe('representation facts: case-permutation parity', () => {
  test('Content-Encoding: gzip is compressed under every header-name casing', () => {
    for (const name of ENCODING_NAMES) {
      const headers = { [name]: 'gzip' }
      assert.equal(requestRepresentationFacts(headers).isCompressed, true, name)
      assert.equal(hasCompressedContentEncoding(headers), true, name)
      const cls = classifyRequestMutation({ method: 'GET', pathAndQuery: '/items', headers })
      assert.equal(cls.hasCompressedBody, true, name)
      assert.equal(cls.isReadOnly, false, name)
      assert.equal(cls.isStructuralMutation, true, name)
    }
  })

  test('compressed JSON-RPC bodies are never decoded under any casing', () => {
    const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'items.list', params: [] })
    for (const name of ENCODING_NAMES) {
      const inspection = inspectJsonRpcPayload(body, {
        'content-type': 'application/json',
        [name]: 'gzip',
      })
      assert.equal(inspection.isJsonRpc, false, name)
    }
  })

  test('multipart Content-Type is detected under every header-name casing', () => {
    for (const name of TYPE_NAMES) {
      const headers = { [name]: 'multipart/form-data; boundary=abc123' }
      assert.equal(detectMultipartRequest({ headers }), 'multipart', name)
      const cls = classifyRequestMutation({ method: 'GET', pathAndQuery: '/upload', headers })
      assert.equal(cls.kind, 'multipart_upload', name)
      assert.equal(cls.hasMultipart, true, name)
    }
  })
})

describe('representation facts: identity coding', () => {
  test('a single identity token (any case) is uncompressed', () => {
    for (const value of ['identity', 'IDENTITY', ' Identity ']) {
      const facts = requestRepresentationFacts({ 'Content-Encoding': value })
      assert.deepEqual(facts.codings, ['identity'], value)
      assert.equal(facts.isCompressed, false, value)
    }
    const cls = classifyRequestMutation({
      method: 'GET',
      pathAndQuery: '/items',
      headers: { 'Content-Encoding': 'identity' },
    })
    assert.equal(cls.kind, 'read_only_http')
  })

  test('identity, identity and other multi-token / trailing-separator codings fail closed', () => {
    for (const value of [
      'identity, identity',
      'identity,',
      'identity identity',
      'gzip, identity',
      'br',
    ]) {
      assert.equal(
        requestRepresentationFacts({ 'content-encoding': value }).isCompressed,
        true,
        value,
      )
      assert.equal(hasCompressedContentEncoding({ 'Content-Encoding': value }), true, value)
    }
    assert.deepEqual(requestRepresentationFacts({ 'content-encoding': 'GZIP, Br' }).codings, [
      'gzip',
      'br',
    ])
  })

  test('absent or blank Content-Encoding is uncompressed', () => {
    assert.equal(requestRepresentationFacts(undefined).isCompressed, false)
    assert.equal(requestRepresentationFacts({ 'Content-Encoding': '   ' }).isCompressed, false)
    assert.deepEqual(requestRepresentationFacts({}).codings, [])
  })
})

describe('representation facts: multipart boundary', () => {
  test('missing, empty, and quoted-empty boundaries are malformed multipart', () => {
    const cases: ReadonlyArray<[string, 'absent' | 'empty']> = [
      ['multipart/form-data', 'absent'],
      ['multipart/form-data; charset=utf-8', 'absent'],
      ['multipart/form-data; boundary=', 'empty'],
      ['multipart/form-data; boundary=""', 'empty'],
      ['multipart/form-data; BOUNDARY = "  "', 'empty'],
    ]
    for (const [value, kind] of cases) {
      assert.equal(requestRepresentationFacts({ 'Content-Type': value }).boundary.kind, kind, value)
      assert.equal(
        detectMultipartRequest({ headers: { 'CONTENT-TYPE': value } }),
        'malformed_multipart',
        value,
      )
    }
  })

  test('quoted and bare boundaries are well-formed and expose the unquoted value', () => {
    assert.deepEqual(
      requestRepresentationFacts({ 'content-type': 'Multipart/Form-Data; Boundary="x-y z"' }),
      {
        contentType: 'Multipart/Form-Data; Boundary="x-y z"',
        mediaType: 'multipart/form-data',
        codings: [],
        isCompressed: false,
        boundary: { kind: 'present', value: 'x-y z' },
      },
    )
    assert.equal(
      detectMultipartRequest({ headers: { 'Content-Type': 'multipart/mixed; boundary=b1' } }),
      'multipart',
    )
  })

  test('non-multipart media types are not multipart', () => {
    assert.equal(
      detectMultipartRequest({ headers: { 'Content-Type': 'application/json' } }),
      'none',
    )
    assert.equal(
      requestRepresentationFacts({ 'Content-Type': 'application/json' }).boundary.kind,
      'absent',
    )
  })
})
