/**
 * @kernel
 * systemic-24cc60a9db: an automatic persisted query (APQ) registration sends the GraphQL document together with its
 * sha256 hash. The anonymous side of the public-route veto registered the hash only for a slot without root selections,
 * so a served anonymous registration whose root field is aliased never overlapped a later hash-only call on the same
 * document: the data keys of the two replies are the alias, the anonymous tokens hold the schema field.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'

import {
  protocolOperationsOverlapForPublicVeto,
  type ProtocolRequestInput,
} from '../src/server/protocol/operation-ir.ts'

const sha256 = (text: string) => createHash('sha256').update(text).digest('hex')
const DOC = 'query Doc($id: ID!) { item: record(id: $id) { id body } }'
const OTHER_DOC = 'query Banner { top: banner { text } }'

const gqlPost = (body: unknown): ProtocolRequestInput => ({
  origin: 'http://app.test',
  method: 'POST',
  path: '/graphql',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify(body),
})
const ok = (json: unknown) => ({
  status: 200,
  headers: { 'content-type': 'application/json' },
  json,
})
const apq = (sha256Hash: string) => ({ persistedQuery: { version: 1, sha256Hash } })
const register = (query: string, id: string) =>
  gqlPost({ query, variables: { id }, extensions: apq(sha256(query)) })
const hashOnly = (query: string, id: string) =>
  gqlPost({ variables: { id }, extensions: apq(sha256(query)) })

const ANON_SERVED = ok({ data: { item: { id: 'r2', body: 'public' } } })
const PROBE_SERVED = ok({ data: { item: { id: 'r1', body: 'record' } } })
const REFUSED = ok({ data: null, errors: [{ message: 'Unauthenticated' }] })

const overlap = protocolOperationsOverlapForPublicVeto

describe('systemic-24cc60a9db: a served anonymous APQ registration joins the public-route veto', () => {
  it('overlaps a hash-only probe of the same aliased document', () => {
    assert.equal(overlap(register(DOC, 'r2'), ANON_SERVED, hashOnly(DOC, 'r1'), PROBE_SERVED), true)
  })

  it('overlaps a hash-only probe whose own reply carries no data', () => {
    assert.equal(overlap(register(DOC, 'r2'), ANON_SERVED, hashOnly(DOC, 'r1'), REFUSED), true)
  })

  it('TP twin: a refused anonymous registration never overlaps', () => {
    assert.equal(overlap(register(DOC, 'r2'), REFUSED, hashOnly(DOC, 'r1'), PROBE_SERVED), false)
  })

  it('TP twin: a served anonymous registration of another document never overlaps', () => {
    const banner = ok({ data: { top: { text: 'hello' } } })
    assert.equal(
      overlap(register(OTHER_DOC, 'x'), banner, hashOnly(DOC, 'r1'), PROBE_SERVED),
      false,
    )
  })

  it('TP twin: a hashless extension beside two different documents is no shared operation', () => {
    const hashless = (query: string) =>
      gqlPost({ query, variables: { id: 'r1' }, extensions: { persistedQuery: { version: 1 } } })
    const banner = ok({ data: { top: { text: 'hello' } } })
    assert.equal(overlap(hashless(OTHER_DOC), banner, hashless(DOC), PROBE_SERVED), false)
  })

  // R3-05 finding 1: the hash must not switch on matching by bare field name across operation types.
  it('TP twin: a registered public query never overlaps a mutation of the same field name', () => {
    const write = gqlPost({ query: 'mutation W($id: ID!) { record(id: $id) { id } }' })
    const query = 'query Q($id: ID!) { record(id: $id) { id } }'
    const served = ok({ data: { record: { id: 'r2' } } })
    assert.equal(overlap(register(query, 'r2'), served, write, served), false)
  })

  // R3-05 finding 2: a document is public only when the anonymous caller was served all of it.
  const PAGE = 'query Page($id: ID!) { top: banner { text } item: record(id: $id) { id } }'
  const bannerOnly = ok({ data: { top: { text: 'hello' }, item: null } })
  const recordOnly = ok({ data: { top: null, item: { id: 'r1' } } })
  for (const [name, send] of [
    ['registering', register],
    ['hash-only', hashOnly],
  ] as const)
    it(`TP twin: a partly served registration never overlaps the other field of a ${name} probe`, () => {
      assert.equal(overlap(register(PAGE, 'r2'), bannerOnly, send(PAGE, 'r1'), recordOnly), false)
    })

  it('overlaps a hash-only probe of a document the anonymous caller was served in full', () => {
    const all = ok({ data: { top: { text: 'hello' }, item: { id: 'r2' } } })
    assert.equal(overlap(register(PAGE, 'r2'), all, hashOnly(PAGE, 'r1'), recordOnly), true)
  })

  it('TP twin: a document sent beside the hash of another document registers nothing', () => {
    const forged = gqlPost({ query: OTHER_DOC, extensions: apq(sha256(DOC)) })
    const banner = ok({ data: { top: { text: 'hello' } } })
    assert.equal(overlap(forged, banner, hashOnly(DOC, 'r1'), PROBE_SERVED), false)
  })

  it('TP twin: the hash of a document with two operations names neither of them', () => {
    const two = 'query A { top: banner { text } } query B { item: record(id: 1) { id } }'
    const extensions = apq(sha256(two))
    const a = gqlPost({ query: two, operationName: 'A', extensions })
    const b = gqlPost({ operationName: 'B', extensions })
    assert.equal(overlap(a, ok({ data: { top: { text: 'hello' } } }), b, PROBE_SERVED), false)
  })

  it('TP twin: an omitted root field whose alias is a prototype key never counts as served', () => {
    const doc =
      'query Page($id: ID!, $show: Boolean!) { top: banner { text } valueOf: record(id: $id) @include(if: $show) { id } }'
    const reg = gqlPost({
      query: doc,
      variables: { id: 'r2', show: false },
      extensions: apq(sha256(doc)),
    })
    const probe = gqlPost({
      variables: { id: 'r1', show: true },
      extensions: apq(sha256(doc)),
    })
    const served = ok({ data: { top: null, valueOf: { id: 'r1' } } })
    assert.equal(overlap(reg, ok({ data: { top: { text: 'hello' } } }), probe, served), false)
  })
})
