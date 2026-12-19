/**
 * QA-78BB41BA2: a GraphQL document in a POST form / multipart body is the executed operation. A URL `?query=` read decoy
 * never relabels it as a read, and a URL carrier that disagrees with a body envelope fails closed (never a read).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  decodeProtocolRequest,
  inspectGraphqlRequestSlots,
} from '../src/server/protocol/operation-ir.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const READ = 'query { me { id } }'
const WRITE = 'mutation { deleteUser(id: 1) { id } }'
const FORM = { 'content-type': 'application/x-www-form-urlencoded' }
const urlRead = `/graphql?query=${encodeURIComponent(READ)}`
const form = (fields: Record<string, string>): string => new URLSearchParams(fields).toString()
const post = (path: string, headers: Record<string, string>, body: unknown) =>
  ({ origin: ORIGIN, method: 'POST', path, headers, body }) as const

test('form-body mutation behind a URL ?query= read decoy decodes as the mutation, never a read', () => {
  const req = post(urlRead, FORM, form({ query: WRITE }))
  const d = decodeProtocolRequest(req)
  assert.equal(d.transport, 'graphql')
  assert.equal(d.opId, 'gql:mutation:deleteUser')
  assert.equal(d.isReadOperation, false)
  // The URL/body carrier conflict marks the slot truncated, so no denial or binding check can trust it.
  assert.equal(inspectGraphqlRequestSlots(req)![0]!.truncated, true)
})

test('form-body mutation without a URL carrier decodes as the mutation', () => {
  const req = post('/graphql', FORM, form({ query: WRITE }))
  const d = decodeProtocolRequest(req)
  assert.equal(d.opId, 'gql:mutation:deleteUser')
  assert.equal(d.isReadOperation, false)
  assert.equal(inspectGraphqlRequestSlots(req)![0]!.truncated, false)
})

test('form-body read behind a differing URL carrier fails closed as a non-read truncated slot', () => {
  for (const path of [
    `/graphql?query=${encodeURIComponent(WRITE)}`,
    urlRead.replace('me', 'feed'),
  ]) {
    const d = decodeProtocolRequest(post(path, FORM, form({ query: READ })))
    assert.equal(d.opId, 'gql:truncated', path)
    assert.equal(d.isReadOperation, false, path)
  }
  // A JSON body read beside a URL mutation (URL-first servers execute the URL) is never a read either.
  const json = post(
    `/graphql?query=${encodeURIComponent(WRITE)}`,
    { 'content-type': 'application/json' },
    {
      query: READ,
    },
  )
  assert.equal(decodeProtocolRequest(json).isReadOperation, false)
})

test('repeated form carrier fields never resolve to one document', () => {
  const body = `${form({ query: READ })}&${form({ query: WRITE })}`
  const d = decodeProtocolRequest(post('/graphql', FORM, body))
  assert.equal(d.opId, 'gql:truncated')
  assert.equal(d.isReadOperation, false)
})

test('multipart field body carrying a mutation is the body carrier', () => {
  const b = 'qa78bnd'
  const body = `--${b}\r\nContent-Disposition: form-data; name="query"\r\n\r\n${WRITE}\r\n--${b}--\r\n`
  const d = decodeProtocolRequest(
    post(urlRead, { 'content-type': `multipart/form-data; boundary=${b}` }, body),
  )
  assert.equal(d.opId, 'gql:mutation:deleteUser')
  assert.equal(d.isReadOperation, false)
})

test('clean twins: GET ?query= read, JSON body read, and an echoed URL document stay reads', () => {
  const get = decodeProtocolRequest({ origin: ORIGIN, method: 'GET', path: urlRead })
  assert.equal(get.opId, 'gql:query:me')
  assert.equal(get.isReadOperation, true)
  const json = post('/graphql', { 'content-type': 'application/json' }, { query: READ })
  assert.equal(decodeProtocolRequest(json).opId, 'gql:query:me')
  assert.equal(decodeProtocolRequest(json).isReadOperation, true)
  const formRead = decodeProtocolRequest(post('/graphql', FORM, form({ query: READ })))
  assert.equal(formRead.opId, 'gql:query:me')
  assert.equal(formRead.isReadOperation, true)
  // The URL repeating the sole body document byte for byte is no conflict.
  const echoed = post(urlRead, FORM, form({ query: READ }))
  assert.equal(decodeProtocolRequest(echoed).isReadOperation, true)
  assert.equal(inspectGraphqlRequestSlots(echoed)![0]!.truncated, false)
})

test('R3-05 review: a URL operationName that differs from the body selector fails closed (never a read)', () => {
  const doc = `query A { me { id } } ${WRITE.replace('mutation', 'mutation B')}`
  const formReq = post('/graphql?operationName=B', FORM, form({ query: doc, operationName: 'A' }))
  assert.equal(decodeProtocolRequest(formReq).isReadOperation, false)
  assert.equal(inspectGraphqlRequestSlots(formReq)![0]!.truncated, true)
  const json = post(
    '/graphql?operationName=B',
    { 'content-type': 'application/json' },
    { query: doc, operationName: 'A' },
  )
  assert.equal(decodeProtocolRequest(json).isReadOperation, false)
  // The URL repeating the body selector byte for byte is no conflict.
  const same = post('/graphql?operationName=A', FORM, form({ query: doc, operationName: 'A' }))
  assert.equal(decodeProtocolRequest(same).opId, 'gql:query:me')
})

test('R3-05 review: an undecodable multipart upload operations part beside a query field never decodes as a read', () => {
  const b = 'qa78rv'
  const part = (name: string, v: string) =>
    `--${b}\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${v}\r\n`
  const ops = JSON.stringify({ query: WRITE })
  const body = `${part('operations', ops)}${part('operations', ops)}${part('query', READ)}--${b}--\r\n`
  const d = decodeProtocolRequest(
    post('/graphql', { 'content-type': `multipart/form-data; boundary=${b}` }, body),
  )
  assert.equal(d.opId, 'gql:truncated')
  assert.equal(d.isReadOperation, false)
})
