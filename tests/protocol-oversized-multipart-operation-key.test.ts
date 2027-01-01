/**
 * Proof (c60-2046d38526): a header-bounded multipart body over the IR parse bound (`MAX_JSON_PARSE_CHARS`) must not
 * collapse a multiplexed GraphQL-upload / no-JS Server Action operation into a bare `POST /path` REST key: an action
 * keeps its id, a GraphQL upload fails closed to `OVERSIZED_OP_ID`, and neither is ever a successful arg decode. Small-body clean twins pin the current correct decoding.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { graphqlPostStateEffect } from '../src/server/protocol/graphql-document-ops.ts'
import { OVERSIZED_OP_ID } from '../src/server/protocol/operation-key-serializer.ts'
import {
  decodeProtocolRequest,
  decodeRequestArgsMeta,
  MAX_JSON_PARSE_CHARS,
} from '../src/server/protocol/operation-ir.ts'

const ORIGIN = 'https://app-a.example.test'
const BOUNDARY = 'kovoOversizedBoundary7f31'
const HEADERS = { 'content-type': `multipart/form-data; boundary=${BOUNDARY}` }
const ACTION_ID = 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678'

type Part = readonly [name: string, value: string, filename?: string]

function multipartBody(parts: readonly Part[]): string {
  const framed = parts.map(([name, value, filename]) => {
    const disposition = filename
      ? `Content-Disposition: form-data; name="${name}"; filename="${filename}"\r\nContent-Type: image/png`
      : `Content-Disposition: form-data; name="${name}"`
    return `--${BOUNDARY}\r\n${disposition}\r\n\r\n${value}\r\n`
  })
  return `${framed.join('')}--${BOUNDARY}--\r\n`
}

const filePayload = (big: boolean): string =>
  'x'.repeat(big ? MAX_JSON_PARSE_CHARS + 300 * 1024 : 64)

function graphqlUpload(big: boolean, opName: string): string {
  const operations = JSON.stringify({
    operationName: opName,
    query: `mutation ${opName}($file: Upload!) { ${opName.toLowerCase()}(file: $file) { id } }`,
    variables: { file: null },
  })
  return multipartBody([
    ['operations', operations],
    ['map', JSON.stringify({ 0: ['variables.file'] })],
    ['0', filePayload(big), 'photo.png'],
  ])
}

function noJsAction(big: boolean): string {
  return multipartBody([
    [`$ACTION_ID_${ACTION_ID}`, ''],
    ['title', 'hello'],
    ['attachment', filePayload(big), 'photo.png'],
  ])
}

function decode(path: string, body: string) {
  const req = { origin: ORIGIN, method: 'POST', path, headers: HEADERS, body }
  const ir = decodeProtocolRequest(req)
  return { ir, decodeSucceeded: decodeRequestArgsMeta(req, ir).decodeSucceeded }
}

function assertOversized({ ir, decodeSucceeded }: ReturnType<typeof decode>): void {
  assert.equal(ir.operationKey, `POST /graphql#${OVERSIZED_OP_ID}`)
  assert.deepEqual(ir.fidelity, { kind: 'opaque', reason: 'oversized_body' })
  assert.equal(ir.isReadOperation, false)
  assert.equal(decodeSucceeded, false)
}

test('clean twin: small GraphQL upload decodes as graphql with a per-operation key', () => {
  const { ir } = decode('/graphql', graphqlUpload(false, 'UploadAvatar'))
  assert.equal(ir.transport, 'graphql')
  assert.notEqual(
    ir.operationKey,
    decode('/graphql', graphqlUpload(false, 'UploadReceipt')).ir.operationKey,
  )
})

test('clean twin: small no-JS Server Action form decodes as next-action', () => {
  const { ir, decodeSucceeded } = decode('/page', noJsAction(false))
  assert.equal(ir.transport, 'next-action')
  assert.equal(decodeSucceeded, true)
})

test('an oversized GraphQL upload is opaque, never the bare REST key, and never credits its args', () => {
  const form = multipartBody([
    ['query', 'mutation { archive(id: "1") { id } }'],
    ['file', filePayload(true), 'photo.png'],
  ])
  for (const body of [graphqlUpload(true, 'UploadAvatar'), form])
    for (const path of ['/graphql', '/graphql?query=%7Bme%7Bid%7D%7D'])
      assertOversized(decode(path, body))
})

test('TP twin: an oversized GraphQL mutation upload still writes, and a read stays unknown, as its JSON twin does', () => {
  const effect = (parts: readonly Part[], path = '/graphql') =>
    graphqlPostStateEffect({
      path,
      headers: HEADERS,
      body: multipartBody([...parts, ['0', filePayload(true), 'photo.png']]),
    })
  const mutation = 'mutation { archive(id: "1") { id } }'
  const read = 'query { note(id: "1") { id } }'
  assert.equal(effect([['operations', JSON.stringify({ query: mutation })]]), 'write')
  assert.equal(effect([['query', mutation]]), 'write')
  assert.equal(effect([['operations', JSON.stringify({ query: read })]]), 'unknown')
  assert.equal(effect([['query', read]]), 'unknown')
  assert.equal(effect([['title', 'hello']], '/api/files'), 'write')
})

test('an oversized no-JS Server Action keeps the key of its small twin and never credits its args', () => {
  const { ir, decodeSucceeded } = decode('/page', noJsAction(true))
  assert.equal(ir.transport, 'next-action')
  assert.equal(ir.operationKey, decode('/page', noJsAction(false)).ir.operationKey)
  assert.equal(decodeSucceeded, false)
})

test('an `operations` part past the bound fails closed to OVERSIZED_OP_ID, even beside a URL document', () => {
  const operations = JSON.stringify({
    query: 'mutation Save($note: String!) { save(note: $note) { id } }',
    variables: { note: filePayload(true) },
  })
  for (const path of ['/graphql', '/graphql?query=%7Bme%7Bid%7D%7D']) {
    assertOversized(decode(path, multipartBody([['operations', operations]])))
  }
})

test('clean twin: a large plain REST upload stays its own REST operation, with its body args unread', () => {
  const body = multipartBody([
    ['title', 'hello'],
    ['attachment', filePayload(true), 'photo.png'],
  ])
  const { ir, decodeSucceeded } = decode('/api/files', body)
  assert.equal(ir.operationKey, 'POST /api/files')
  assert.deepEqual(ir.fidelity, { kind: 'exact' })
  assert.deepEqual(ir.args, {})
  assert.ok(ir.transport === 'rest')
  assert.deepEqual(ir.bodyRead, { kind: 'unread', reason: 'oversized' })
  assert.equal(decodeSucceeded, false)
})
