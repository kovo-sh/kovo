// @kernel @fixes c60-79ae91156f c60-c0c7d377c8
/**
 * QA c60-79ae91156f guard suite (< 1s): the kernel read-only GraphQL predicate (`isReadOnlyGraphqlRequest`, and through
 * it `stepReadsState` / `stepMutatesState`) reads the whole wire request through the shared protocol verdict
 * (`isReadOnlyGraphqlPost`: codec over path + URL carriers + headers + body, AND the token parser). A `POST /graphql`
 * whose read-only JSON body rides beside a conflicting URL `?query=` / `?extensions=` / `?operationName=` carrier (or a
 * repeated URL `query` key) is never a read: a URL-first server may run the URL document. Clean twins (no URL carrier,
 * an unrelated URL parameter, or a URL `?query=` repeating the body document byte-for-byte) stay reads.
 * c60-c0c7d377c8: a read verb whose URL carries a GraphQL mutation (`GET /graphql?query=mutation{...}`) is no read, and a raw
 * `application/graphql` body beside a URL `?extensions=` / `?operationName=` carrier is a carrier conflict.
 * Defensive QA framing: pure in-memory differential verification fixtures only.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import {
  isReadOnlyGraphqlRequest,
  stepMayMutate,
  stepMutatesState,
  stepReadsState,
  stepStateEffect,
} from '../src/server/oracle-invariants.ts'

type GraphqlStepView = Parameters<typeof isReadOnlyGraphqlRequest>[0]

const READ_DOC = 'query NoteMeta($id: ID!) { note(id: $id) { id wordCount } }'
const MUTATION_DOC = 'mutation M { deleteNote(id: "note_1") { id } }'
const readBody = JSON.stringify({
  operationName: 'NoteMeta',
  query: READ_DOC,
  variables: { id: 'note_1' },
})
const enc = encodeURIComponent

const post = (
  pathAndQuery: string | undefined,
  extra: Partial<GraphqlStepView> = {},
): GraphqlStepView => ({
  method: 'POST',
  ...(pathAndQuery === undefined ? {} : { pathAndQuery }),
  requestBody: readBody,
  requestHeaders: { 'Content-Type': 'application/json' },
  ...extra,
})

// c60-dcb4c49ebf: a read-only GraphQL body the whole request does not keep a read is `unknown` (never a write): a
// conflicting URL carrier makes the document ambiguous, so no polarity may treat it as proven either way.
function assertRead(step: GraphqlStepView, read: boolean, label: string): void {
  assert.equal(isReadOnlyGraphqlRequest(step), read, `isReadOnlyGraphqlRequest: ${label}`)
  assert.equal(stepReadsState(step), read, `stepReadsState: ${label}`)
  assert.equal(stepStateEffect(step), read ? 'read' : 'unknown', `stepStateEffect: ${label}`)
  assert.equal(stepMutatesState(step), false, `stepMutatesState: ${label}`)
  assert.equal(stepMayMutate(step), !read, `stepMayMutate: ${label}`)
}

test('kernel read-only check fails closed when a URL ?query= mutation conflicts with a read-only JSON body', () => {
  assertRead(post(`/graphql?query=${enc(MUTATION_DOC)}`), false, 'URL mutation carrier')
})

test('every conflicting URL GraphQL carrier beside a read-only body fails closed', () => {
  const persisted = enc(
    JSON.stringify({ persistedQuery: { version: 1, sha256Hash: 'a'.repeat(64) } }),
  )
  assertRead(post(`/graphql?extensions=${persisted}`), false, 'URL persisted-query extensions')
  assertRead(
    post('/graphql?operationName=Other'),
    false,
    'URL operationName naming another operation',
  )
  assertRead(
    post(`/graphql?query=${enc(READ_DOC)}&query=${enc(READ_DOC)}`),
    false,
    'repeated URL query key',
  )
  assertRead(
    post(`/graphql?query=${enc('query Other { viewer { id } }')}`),
    false,
    'URL read naming another document',
  )
  // A raw-document body (no JSON envelope) still folds against the URL carrier it rides beside.
  const rawDoc = { requestBody: READ_DOC, requestHeaders: { 'content-type': 'text/plain' } }
  assertRead(
    post(`/graphql?query=${enc(MUTATION_DOC)}`, rawDoc),
    false,
    'raw document beside URL mutation',
  )
  assertRead(
    post('/graphql?query=x', rawDoc),
    false,
    'raw document beside an unparsed URL document',
  )
})

// c60-dcb4c49ebf: a step with no recorded target is `unknown` (its URL carriers are unseen): the three-valued effect lets
// every caller pick its own polarity (`stepMayReadState` for the export-readback veto), so no `/` default is needed.
test('a step with no recorded request target is unknown, never a read of `/`', () => {
  assertRead(post(undefined), false, 'no recorded request target')
})

test('c60-c0c7d377c8: a read verb carrying a URL GraphQL mutation is no read', () => {
  for (const method of ['GET', 'HEAD']) {
    for (const doc of [MUTATION_DOC, 'subscription S { noteChanged { id } }']) {
      const step: GraphqlStepView = { method, pathAndQuery: `/graphql?query=${enc(doc)}` }
      assert.equal(stepReadsState(step), false, `${method} ${doc}`)
      assert.equal(isReadOnlyGraphqlRequest(step), false, `${method} ${doc}`)
      // c60-dcb4c49ebf: unknown, never a write (a REST route ignoring `?query=` serves a read).
      assert.equal(stepStateEffect(step), 'unknown', `${method} ${doc}`)
    }
  }
  // Clean twins: a URL-carried read query, a plain REST GET, and an unrelated parameter stay reads.
  assert.equal(
    stepReadsState({ method: 'GET', pathAndQuery: `/graphql?query=${enc(READ_DOC)}` }),
    true,
  )
  assert.equal(stepReadsState({ method: 'GET', pathAndQuery: '/api/notes/note_1?locale=en' }), true)
  assert.equal(stepReadsState({ method: 'GET', pathAndQuery: '/graphql' }), true)
  assert.equal(stepStateEffect({ method: 'GET' }), 'unknown') // c60-dcb4c49ebf: no recorded target
})

test('c60-c0c7d377c8: raw application/graphql body + URL ?extensions= / ?operationName= is a carrier conflict', () => {
  const persisted = enc(
    JSON.stringify({ persistedQuery: { version: 1, sha256Hash: 'b'.repeat(64) } }),
  )
  const raw = { requestBody: READ_DOC, requestHeaders: { 'content-type': 'application/graphql' } }
  for (const [label, path] of [
    ['URL extensions', `/graphql?extensions=${persisted}`],
    ['URL operationName', '/graphql?operationName=NoteMeta'],
    ['URL operationName naming another op', '/graphql?operationName=Other'],
  ] as const) {
    const d = decodeProtocolRequest({
      method: 'POST',
      path,
      headers: { 'content-type': 'application/graphql' },
      body: READ_DOC,
    })
    assert.equal(d.isReadOperation, false, `codec: ${label}`)
    assertRead(post(path, raw), false, label)
  }
  // Clean twin: the raw read document with no URL carrier (or an unrelated parameter) stays a read.
  assertRead(post('/graphql', raw), true, 'raw application/graphql read')
  assertRead(
    post('/graphql?locale=en', raw),
    true,
    'raw application/graphql read + unrelated param',
  )
})

test('clean twins: no conflicting URL carrier keeps the read-only GraphQL POST a read', () => {
  assertRead(post('/graphql'), true, 'no URL carrier')
  assertRead(post('/graphql?locale=en'), true, 'unrelated URL parameter')
  assertRead(post(`/graphql?query=${enc(READ_DOC)}`), true, 'URL query repeating the body document')
  assertRead(
    post('/graphql?operationName=NoteMeta'),
    true,
    'URL operationName repeating the body selector',
  )
  const rawDoc = { requestBody: READ_DOC, requestHeaders: { 'content-type': 'text/plain' } }
  assertRead(post('/graphql', rawDoc), true, 'raw document read body')
  // The method still decides first: a GET or PUT is never a body-carried GraphQL read.
  assert.equal(isReadOnlyGraphqlRequest({ ...post('/graphql'), method: 'PUT' }), false)
})

test('R3-05 corpus pin: the URL-carrier readback variant is a rejecting FP over oracle-invariants-1', () => {
  const pin = JSON.parse(
    readFileSync(
      new URL(
        './parity/corpus/r305-qa-c60-79ae91156f-graphql-url-carrier-fp.json',
        import.meta.url,
      ),
      'utf8',
    ),
  ) as {
    side: string
    expected: { confirmed: boolean }
    covers: { files: string[] }
    exchanges: { id: string; method: string; pathAndQuery: string; requestJson?: unknown }[]
  }
  assert.equal(pin.side, 'fp')
  assert.equal(pin.expected.confirmed, false)
  assert.ok(pin.covers.files.includes('src/server/kernel/invariants/oracle-invariants-1.ts'))
  const rb = pin.exchanges.find(e => e.id === 'hop2_rb')
  assert.ok(rb, 'pin carries the readback exchange')
  const step: GraphqlStepView = {
    method: rb.method,
    pathAndQuery: rb.pathAndQuery,
    requestBody: JSON.stringify(rb.requestJson),
  }
  assertRead(step, false, 'pinned readback with a URL mutation carrier')
  assertRead({ ...step, pathAndQuery: '/graphql' }, true, 'pinned readback clean twin')
})
