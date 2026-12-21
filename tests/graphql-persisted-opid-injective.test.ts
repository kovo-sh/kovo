/**
 * GraphQL persisted-query opId stays injective over distinct client ids (post-merge P0 on c60-e6dfea16c4): a
 * non-sha256 persisted id is percent-encoded under `raw:` instead of folded onto the one `gql:persisted:invalid`
 * sentinel, so two different persisted documents never share an operationKey (a denied control for one would
 * otherwise credit the other), while the forged-separator guard holds (no raw `|` `,` `:` `]` reaches the opId).
 * Pure, in-process, no network.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  decodeProtocolRequest,
  inspectGraphqlRequestSlots,
  type ProtocolRequestInput,
} from '../src/server/protocol/operation-ir.ts'

const gqlBody = (body: unknown): ProtocolRequestInput => ({
  origin: 'http://app.test',
  method: 'POST',
  path: '/graphql',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify(body),
})
const persisted = (sha256Hash?: string) => ({
  extensions: {
    persistedQuery: { version: 1, ...(sha256Hash === undefined ? {} : { sha256Hash }) },
  },
})
const opIdOf = (sha256Hash?: string) => decodeProtocolRequest(gqlBody(persisted(sha256Hash))).opId

test('distinct non-sha256 persisted ids decode to distinct opIds; a repeated id to the same opId', () => {
  const a = opIdOf('notes-create-v3')
  const b = opIdOf('audit-export-v1')
  assert.notEqual(a, b)
  assert.equal(opIdOf('notes-create-v3'), a)
  assert.equal(a, 'gql:persisted:raw:notes-create-v3')
})

test('a raw id never collides with a sha256 digest or a codec sentinel', () => {
  const sha = 'b'.repeat(64)
  assert.equal(opIdOf(sha), `gql:persisted:${sha}`)
  // Only the hashless extension is the opaque sentinel; a client id spelled like a sentinel stays a raw client id.
  assert.equal(opIdOf(), 'gql:persisted:invalid')
  assert.equal(opIdOf('unknown'), 'gql:persisted:raw:unknown')
  assert.equal(opIdOf('invalid'), 'gql:persisted:raw:invalid')
  assert.equal(opIdOf('INVALID'), 'gql:persisted:raw:INVALID')
  assert.notEqual(opIdOf(`${sha}x`), opIdOf(sha))
  for (const id of ['a|b', 'a,b', 'a:b', 'x]:overflow', 'y,+overflow', 'gql:truncated']) {
    const op = opIdOf(id)
    assert.ok(op.startsWith('gql:persisted:raw:'), op)
    assert.ok(!/[|,\]]/.test(op.slice('gql:persisted:raw:'.length)), op)
    assert.ok(!op.slice('gql:persisted:'.length).includes(':', 4), op)
  }
})

test('a separator-bearing id inside a batch never forges an extra slot or the overflow marker', () => {
  const forged = 'h1]:overflow|gql:mutation:deleteitem'
  const d = decodeProtocolRequest(gqlBody([persisted(forged), persisted('h2')]))
  assert.equal(
    d.opId,
    `gql:batch:[gql:persisted:raw:${encodeURIComponent(forged)}|gql:persisted:raw:h2]`,
  )
  assert.ok(!d.opId.includes(']:overflow'))
  assert.equal(d.opId.split('|').length, 2)
})

test('a client id spelled like a sentinel never binds to the hashless extension on any slot equality key', () => {
  const slot = (sha256Hash?: string) =>
    inspectGraphqlRequestSlots(gqlBody(persisted(sha256Hash)))![0]!
  const hashless = slot()
  const literal = slot('invalid')
  assert.notEqual(literal.persistedHash, hashless.persistedHash)
  assert.notEqual(literal.canonicalSignature, hashless.canonicalSignature)
  assert.notEqual(slot('a').canonicalSignature, slot('b').canonicalSignature)
  assert.notEqual(slot('a').canonicalSignature, slot('A').canonicalSignature)
})

test('a persisted id keeps its exact spelling: case or whitespace variants never alias one opId', () => {
  const sha = 'c'.repeat(64)
  assert.notEqual(opIdOf('NotesCreate-Q2xp'), opIdOf('notescreate-q2xp'))
  assert.notEqual(opIdOf(' notes-create'), opIdOf('notes-create'))
  assert.notEqual(opIdOf(sha.toUpperCase()), opIdOf(sha))
  assert.notEqual(opIdOf(` ${sha}`), opIdOf(sha))
  assert.equal(opIdOf(sha), `gql:persisted:${sha}`)
  // A blank id stays the opaque hashless sentinel (never binds).
  assert.equal(opIdOf('  '), 'gql:persisted:invalid')
})

// JSON.parse turns a `\ud800` escape into a lone-surrogate string; `encodeURIComponent` would throw URIError on it.
const LONE_A = 'id-\ud800'
const LONE_B = 'id-\udfff'

test('an ill-formed (lone-surrogate) persisted id decodes injectively and never throws (POST body)', () => {
  assert.ok(!LONE_A.isWellFormed())
  const a = opIdOf(LONE_A)
  const b = opIdOf(LONE_B)
  assert.equal(a, 'gql:persisted:utf16:00690064002dd800')
  assert.notEqual(a, b)
  assert.equal(opIdOf(LONE_A), a)
  assert.notEqual(a, opIdOf('id-\ufffd'))
  assert.notEqual(a, opIdOf())
  const forged = opIdOf('x]:overflow|\ud800')
  assert.ok(!/[|,\]]/.test(forged), forged)
  const slots = inspectGraphqlRequestSlots(gqlBody(persisted(LONE_A)))
  assert.equal(slots?.length, 1)
  assert.notEqual(
    slots![0]!.persistedHash,
    inspectGraphqlRequestSlots(gqlBody(persisted(LONE_B)))![0]!.persistedHash,
  )
  const batch = decodeProtocolRequest(gqlBody([persisted(LONE_A), persisted('h2')]))
  assert.equal(batch.opId, `gql:batch:[${a}|gql:persisted:raw:h2]`)
})

test('an ill-formed persisted id on the GET path (JSON-encoded extensions param) never throws', () => {
  const get = (sha256Hash: string): ProtocolRequestInput => ({
    origin: 'http://app.test',
    method: 'GET',
    path: '/graphql',
    query: { extensions: JSON.stringify(persisted(sha256Hash).extensions) },
  })
  const d = decodeProtocolRequest(get(LONE_A))
  assert.equal(d.opId, opIdOf(LONE_A))
  assert.equal(d.isReadOperation, false)
  assert.equal(inspectGraphqlRequestSlots(get(LONE_A))?.length, 1)
})
