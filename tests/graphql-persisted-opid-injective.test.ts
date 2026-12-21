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
  // The hashless extension stays the opaque sentinel; the literal ids `invalid` / `unknown` are themselves sentinels.
  assert.equal(opIdOf(), 'gql:persisted:invalid')
  assert.equal(opIdOf('unknown'), 'gql:persisted:raw:unknown')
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
