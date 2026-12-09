/**
 * Codec parity contract: the Operation IR (`decodeProtocolRequest`) must project the SAME typed argument slots for
 * one logical request whatever its body encoding. REST JSON / url-encoded / multipart bodies yield identical body
 * slots + args; a GraphQL multipart upload (graphql-multipart-request-spec `operations` + `map` + file parts) decodes
 * to the SAME GraphQL operation and variable slots as the equivalent JSON envelope, never as a `POST /graphql` REST
 * call. Malformed or ambiguous multipart framing fails closed (no GraphQL decode, no invented body slots).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  type ArgSlot,
  decodeProtocolRequest,
  inspectGraphqlRequestSlots,
} from '../src/server/protocol/operation-ir.ts'

const BOUNDARY = 'kovoParityBoundary7f3a'
const MULTIPART_HEADERS = { 'content-type': `multipart/form-data; boundary=${BOUNDARY}` }
const JSON_HEADERS = { 'content-type': 'application/json' }
const FORM_HEADERS = { 'content-type': 'application/x-www-form-urlencoded' }

type Part = readonly [name: string, value: string, filename?: string]

/** CRLF-framed `multipart/form-data` body with the fixed {@link BOUNDARY}; a filename makes it a file part. */
function multipartBody(parts: readonly Part[], boundary = BOUNDARY): string {
  const framed = parts.map(([name, value, filename]) => {
    const disposition = filename
      ? `Content-Disposition: form-data; name="${name}"; filename="${filename}"\r\nContent-Type: text/plain`
      : `Content-Disposition: form-data; name="${name}"`
    return `--${boundary}\r\n${disposition}\r\n\r\n${value}\r\n`
  })
  return `${framed.join('')}--${boundary}--\r\n`
}

const slotKey = (s: ArgSlot): string => `${s.location}:${s.name}:${s.valueType}`
const bodySlots = (slots: readonly ArgSlot[]): string[] =>
  slots
    .filter(s => s.location === 'body')
    .map(slotKey)
    .sort()
const allSlots = (slots: readonly ArgSlot[]): string[] => slots.map(slotKey).sort()

const FIELDS = { title: 'Quarterly notes', ownerId: 'owner-42', note: 'benign text' }

// ---------------------------------------------------------------------------------------------------------------
// REST: JSON vs url-encoded vs multipart
// ---------------------------------------------------------------------------------------------------------------

test('REST parity: JSON, url-encoded and multipart bodies yield identical argSlots and args', () => {
  const path = '/api/items'
  const json = decodeProtocolRequest({
    method: 'POST',
    path,
    headers: JSON_HEADERS,
    body: JSON.stringify(FIELDS),
  })
  const form = decodeProtocolRequest({
    method: 'POST',
    path,
    headers: FORM_HEADERS,
    body: new URLSearchParams(FIELDS).toString(),
  })
  const multi = decodeProtocolRequest({
    method: 'POST',
    path,
    headers: MULTIPART_HEADERS,
    body: multipartBody(Object.entries(FIELDS).map(([k, v]) => [k, v] as const)),
  })

  for (const d of [json, form, multi]) {
    assert.equal(d.transport, 'rest')
    assert.equal(d.opId, 'POST /api/items')
  }
  const expected = ['body:note:string', 'body:ownerId:string', 'body:title:string']
  assert.deepEqual(allSlots(json.argSlots), expected)
  assert.deepEqual(allSlots(form.argSlots), expected, 'url-encoded slots match JSON')
  assert.deepEqual(allSlots(multi.argSlots), expected, 'multipart slots match JSON')
  assert.deepEqual(form.args, json.args)
  assert.deepEqual(multi.args, json.args)
  assert.deepEqual(json.args, FIELDS)
})

test('REST parity: a repeated multipart field is the same array slot as a repeated url-encoded field', () => {
  const path = '/api/items/tags'
  const form = decodeProtocolRequest({
    method: 'POST',
    path,
    headers: FORM_HEADERS,
    body: 'tag=red&tag=blue&title=t',
  })
  const multi = decodeProtocolRequest({
    method: 'POST',
    path,
    headers: MULTIPART_HEADERS,
    body: multipartBody([
      ['tag', 'red'],
      ['tag', 'blue'],
      ['title', 't'],
    ]),
  })
  assert.equal(multi.transport, 'rest')
  assert.deepEqual(bodySlots(multi.argSlots), ['body:tag:array', 'body:title:string'])
  assert.deepEqual(bodySlots(multi.argSlots), bodySlots(form.argSlots))
  assert.deepEqual(multi.args, form.args)
  assert.deepEqual(multi.args.tag, ['red', 'blue'])
})

test('REST parity: a multipart file part is a typed `file` body slot (its text parts stay `string`)', () => {
  const d = decodeProtocolRequest({
    method: 'POST',
    path: '/api/attachments',
    headers: MULTIPART_HEADERS,
    body: multipartBody([
      ['label', 'receipt'],
      ['upload', 'plain file contents', 'notes.txt'],
    ]),
  })
  assert.equal(d.transport, 'rest')
  assert.deepEqual(bodySlots(d.argSlots), ['body:label:string', 'body:upload:file'])
  assert.equal(d.args.upload, 'plain file contents')
})

// ---------------------------------------------------------------------------------------------------------------
// GraphQL: multipart upload vs JSON envelope
// ---------------------------------------------------------------------------------------------------------------

const UPLOAD_QUERY =
  'mutation Upload($file: Upload!, $label: String) { uploadAttachment(file: $file, label: $label) { id } }'
const AVATAR_QUERY = 'mutation Avatar($file: Upload!) { uploadAvatar(file: $file) { id } }'
const UPLOAD_ENVELOPE = { query: UPLOAD_QUERY, variables: { file: null, label: 'x' } }
const FILE_MAP = '{"0":["variables.file"]}'

function gqlMultipart(
  operations: string,
  extra: readonly Part[] = [],
  headers = MULTIPART_HEADERS,
) {
  return {
    method: 'POST',
    path: '/graphql',
    headers,
    body: multipartBody([
      ['operations', operations],
      ['map', FILE_MAP],
      ['0', 'file bytes', 'a.txt'],
      ...extra,
    ]),
  }
}
const gqlJson = (envelope: unknown) => ({
  method: 'POST',
  path: '/graphql',
  headers: JSON_HEADERS,
  body: JSON.stringify(envelope),
})

test('GraphQL parity: a multipart upload decodes to the same operation and slots as the JSON envelope', () => {
  const multi = decodeProtocolRequest(gqlMultipart(JSON.stringify(UPLOAD_ENVELOPE)))
  const json = decodeProtocolRequest(gqlJson(UPLOAD_ENVELOPE))

  assert.equal(json.transport, 'graphql')
  assert.equal(multi.transport, 'graphql', 'multipart upload is GraphQL, not REST')
  assert.notEqual(multi.opId, 'POST /graphql')
  assert.equal(multi.opId, 'gql:mutation:uploadAttachment')
  assert.equal(multi.opId, json.opId)
  assert.equal(multi.operationKey, json.operationKey)
  assert.equal(multi.isReadOperation, false)
  assert.deepEqual(allSlots(multi.argSlots), allSlots(json.argSlots))
  assert.deepEqual(allSlots(multi.argSlots), ['body:file:null', 'body:label:string'])
  assert.deepEqual(multi.args, json.args)
  assert.ok(
    !multi.argSlots.some(s => s.name === 'operations' || s.name === 'map'),
    'no REST form-field slots leak',
  )
})

test('GraphQL parity: two different upload mutations get distinct opIds', () => {
  const a = decodeProtocolRequest(gqlMultipart(JSON.stringify(UPLOAD_ENVELOPE)))
  const b = decodeProtocolRequest(
    gqlMultipart(JSON.stringify({ query: AVATAR_QUERY, variables: { file: null } })),
  )
  assert.equal(a.transport, 'graphql')
  assert.equal(b.transport, 'graphql')
  assert.equal(b.opId, 'gql:mutation:uploadAvatar')
  assert.notEqual(a.opId, b.opId)
  assert.notEqual(a.operationKey, b.operationKey)
})

test('GraphQL parity: a multipart batch `operations` array matches the JSON batch', () => {
  const batch = [UPLOAD_ENVELOPE, { query: AVATAR_QUERY, variables: { file: null } }]
  const multi = decodeProtocolRequest(gqlMultipart(JSON.stringify(batch)))
  const json = decodeProtocolRequest(gqlJson(batch))
  assert.equal(json.transport, 'graphql')
  assert.equal(json.isBatch, true)
  assert.equal(multi.transport, 'graphql')
  assert.equal(multi.isBatch, true)
  assert.equal(multi.opId, json.opId)
  assert.deepEqual(multi.subOperations, json.subOperations)
  assert.deepEqual(allSlots(multi.argSlots), allSlots(json.argSlots))
  assert.ok(multi.argSlots.length > 0)
  assert.ok(
    multi.argSlots.some(s => s.name === '0.label'),
    'first batch slot variables are `0.`-prefixed',
  )
  assert.ok(
    multi.argSlots.every(s => /^\d+\./.test(s.name)),
    'every batch slot is index-prefixed',
  )
  assert.deepEqual(multi.args, json.args)
})

test('GraphQL parity: inspectGraphqlRequestSlots is identical for multipart and JSON', () => {
  const multi = inspectGraphqlRequestSlots(gqlMultipart(JSON.stringify(UPLOAD_ENVELOPE)))
  const json = inspectGraphqlRequestSlots(gqlJson(UPLOAD_ENVELOPE))
  assert.ok(multi && json)
  assert.equal(multi.length, 1)
  assert.deepEqual(multi, json)
  assert.equal(multi[0]!.type, 'mutation')
  assert.deepEqual(
    multi[0]!.rootSelections.map(s => s.field),
    ['uploadAttachment'],
  )
})

// ---------------------------------------------------------------------------------------------------------------
// Fail-closed multipart framing
// ---------------------------------------------------------------------------------------------------------------

test('fail-closed: a duplicated `operations` field is never decoded as GraphQL', () => {
  const d = decodeProtocolRequest(
    gqlMultipart(JSON.stringify(UPLOAD_ENVELOPE), [
      ['operations', JSON.stringify({ query: AVATAR_QUERY, variables: { file: null } })],
    ]),
  )
  assert.notEqual(d.transport, 'graphql')
  assert.equal(
    inspectGraphqlRequestSlots(
      gqlMultipart(JSON.stringify(UPLOAD_ENVELOPE), [['operations', '{}']]),
    ),
    null,
  )
})

test('fail-closed: malformed `operations` JSON is never decoded as GraphQL', () => {
  const d = decodeProtocolRequest(gqlMultipart('{"query": "mutation Upload { uploadAttachment'))
  assert.notEqual(d.transport, 'graphql')
  assert.ok(!d.opId.startsWith('gql:'))
})

test('fail-closed: multipart without a boundary yields no body slots', () => {
  const noBoundary = { 'content-type': 'multipart/form-data' }
  const rest = decodeProtocolRequest({
    method: 'POST',
    path: '/api/items',
    headers: noBoundary,
    body: multipartBody(Object.entries(FIELDS).map(([k, v]) => [k, v] as const)),
  })
  assert.equal(rest.transport, 'rest')
  assert.deepEqual(bodySlots(rest.argSlots), [])
  assert.deepEqual(rest.args, {})

  const gql = decodeProtocolRequest(gqlMultipart(JSON.stringify(UPLOAD_ENVELOPE), [], noBoundary))
  assert.notEqual(gql.transport, 'graphql')
  assert.deepEqual(bodySlots(gql.argSlots), [])
})
