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
})
