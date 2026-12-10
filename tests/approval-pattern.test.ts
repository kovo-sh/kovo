/**
 * Durable approval-lease GraphQL detection reads request documents through the single spec parser
 * (`core/graphql/lexer.ts`), never keyword regexes: comments, directives, batched arrays, escaped
 * envelope keys, URL/form params, and persisted queries must never let a mutation ride a read-only
 * route lease, while plain-text REST `query` fields and GraphQL reads stay eligible (clean twins).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, test } from 'node:test'
import { evaluateLeaseEligibility } from '../src/server/approval-pattern.ts'

const JSON_CT = { 'content-type': 'application/json' }
const PATH = '/api/items/search'

function routeLease(body: string, opts: { path?: string; headers?: Record<string, string> } = {}) {
  return evaluateLeaseEligibility({
    scope: 'route',
    method: 'POST',
    pathAndQuery: opts.path ?? PATH,
    body,
    headers: opts.headers ?? JSON_CT,
  })
}

function assertRefused(
  body: string,
  opts?: { path?: string; headers?: Record<string, string> },
): void {
  const result = routeLease(body, opts)
  assert.equal(result.eligible, false, body)
  assert.equal(result.code, 'graphql_mutation', body)
}

function assertEligible(
  body: string,
  opts?: { path?: string; headers?: Record<string, string> },
): void {
  const result = routeLease(body, opts)
  assert.equal(result.eligible, true, `${body}: ${result.reason ?? ''}`)
}

const sha256 = (text: string): string => createHash('sha256').update(text).digest('hex')

describe('approval lease GraphQL detection via the spec parser', () => {
  test('comment between the operation keyword and its name is still a mutation', () => {
    assertRefused(JSON.stringify({ query: '# note\nmutation # c\n Wipe { wipe { id } }' }))
    assertRefused(JSON.stringify({ query: 'mutation\n# c\nWipe\n{ wipe { id } }' }))
  })

  test('directive before the selection set is still a mutation', () => {
    assertRefused(JSON.stringify({ query: 'mutation Wipe @audit(level: 1) { wipe { id } }' }))
    assertRefused(JSON.stringify({ query: 'subscription S @live { feed { id } }' }))
  })

  test('mutation hidden after a read in a multi-operation document is refused', () => {
    assertRefused(
      JSON.stringify({
        query: 'query A { me { id } } mutation B { wipe { id } }',
        operationName: 'A',
      }),
    )
  })

  test('batched arrays are checked element by element', () => {
    assertRefused(
      JSON.stringify([{ query: '{ me { id } }' }, { query: 'mutation { wipe { id } }' }]),
    )
    assertEligible(
      JSON.stringify([{ query: '{ me { id } }' }, { query: 'query Q { you { id } }' }]),
    )
  })

  test('escaped envelope key never hides the query field', () => {
    assertRefused('{"q\\u0075ery":"mutation { wipe { id } }"}')
  })

  test('hash-only and unbound persisted queries fail closed; a document-bound hash is a read', () => {
    const hashOnly = {
      extensions: {
        persistedQuery: { version: 1, sha256Hash: sha256('mutation { wipe { id } }') },
      },
    }
    assertRefused(JSON.stringify(hashOnly))
    assertRefused(JSON.stringify([{ query: '{ me { id } }' }, hashOnly]))
    const read = '{ me { id } }'
    assertRefused(JSON.stringify({ query: read, ...hashOnly }))
    assertEligible(
      JSON.stringify({
        query: read,
        extensions: { persistedQuery: { version: 1, sha256Hash: sha256(read) } },
      }),
    )
  })

  test('string extensions the strict validator rejects fail closed in every carrier', () => {
    const hash = sha256('mutation { wipe { id } }')
    const pq = `{"version":1,"sha256Hash":"${hash}"}`
    const rejected = [
      `{"persistedQuery":${pq},"persistedQuery":${pq}}`,
      `{"persisted\\u0051uery":${pq}}`,
      `{"persistedQuery":${pq}`,
    ]
    const form = { 'content-type': 'application/x-www-form-urlencoded' }
    for (const ext of rejected) {
      assertRefused('{"name":"qa"}', { path: `${PATH}?extensions=${encodeURIComponent(ext)}` })
      assertRefused(`extensions=${encodeURIComponent(ext)}`, { headers: form })
      assertRefused(JSON.stringify({ extensions: ext }))
      assertRefused(JSON.stringify({ query: '{ me { id } }', extensions: ext }))
    }
    // Clean twins: a string with no persisted query, and an empty param, stay eligible.
    assertEligible(`query=${encodeURIComponent('{ me { id } }')}&extensions=%7B%7D`, {
      headers: form,
    })
    assertEligible(`query=${encodeURIComponent('{ me { id } }')}&extensions=`, { headers: form })
  })

  test('URL query params and form-urlencoded bodies are parsed too', () => {
    const doc = encodeURIComponent('mutation { wipe { id } }')
    assertRefused('{"name":"qa"}', { path: `${PATH}?query=${doc}` })
    assertRefused(`query=${doc}`, {
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
    })
    assertEligible(`query=${encodeURIComponent('{ me { id } }')}`, {
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
    })
  })

  test('raw document body without a GraphQL media type is parsed', () => {
    assertRefused('mutation { wipe { id } }', { headers: { 'content-type': 'text/plain' } })
  })

  test('malformed JSON root fails closed', () => {
    assert.equal(routeLease('{"query":"mutation { wipe }"').eligible, false)
    // Strict-JSON rejections (duplicate keys) on a route lease, which has no body scan, are refused too.
    assertRefused('{"note":"a","note":"b"}')
  })

  test('clean twins: plain-text and structured REST query fields stay eligible', () => {
    assertEligible(JSON.stringify({ query: 'mutation testing' }))
    assertEligible(JSON.stringify({ query: 'hello world' }))
    assertEligible(JSON.stringify({ query: { match: { title: 'mutation' } } }))
    assertEligible(JSON.stringify({ name: 'qa', note: 'mutation { wipe }' }))
    assertEligible('{"name":"qa"}', { path: `${PATH}?query=hello` })
  })
})
