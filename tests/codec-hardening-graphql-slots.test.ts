/**
 * GraphQL wire-slot codec hardening: media-type matching, REST-vs-GraphQL body detection,
 * form-encoded GET documents, multi-definition operation selection, path-agnostic detection, string /
 * block-string / big-number literals, non-finite patch refusal, and nesting-budget fail-closed.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  decodeWireEnvelope,
  encodeWireEnvelope,
  patchWireSlot,
  type SlotTree,
  type WireEnvelopeInput,
} from '../src/server/protocol/slot-codec.ts'
import { scanGraphqlInlineLiteralSpans } from '../src/server/protocol/slot-codec-graphql.ts'

const DOC = 'query Q { user(id: 1) { id } }'

function post(path: string, body: unknown, contentType = 'application/json'): WireEnvelopeInput {
  return {
    method: 'POST',
    path,
    headers: { 'Content-Type': contentType },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  }
}

function leafValues(tree: SlotTree): Record<string, unknown> {
  return Object.fromEntries(tree.leaves.map(leaf => [leaf.path, leaf.value]))
}

test('GQL-01: only the exact application/graphql media type decodes as a raw document', () => {
  for (const ct of ['application/graphql+json', 'application/graphql-response+json']) {
    const graphqlPath = decodeWireEnvelope(post('/graphql', { query: DOC }, ct))
    assert.equal(graphqlPath.format, 'graphql-json', ct)
    assert.equal(leafValues(graphqlPath)['body.query.arg.id'], 1)
    const otherPath = decodeWireEnvelope(
      post('/rpc', { operationName: 'Q' }, `${ct}; charset=utf-8`),
    )
    assert.equal(otherPath.format, 'graphql-json', `${ct} is a GraphQL hint`)
  }
  const raw = decodeWireEnvelope(post('/graphql', DOC, 'application/graphql; charset=utf-8'))
  assert.equal(raw.format, 'graphql-raw')
  assert.equal(leafValues(raw)['body.args.id'], 1)
})

test('WD-05: REST search bodies with a "query" field stay plain JSON without a GraphQL hint', () => {
  const rest = decodeWireEnvelope(post('/api/search', { query: 'shoes', tenantId: 't1' }))
  assert.equal(rest.format, 'json')
  assert.equal(leafValues(rest)['body.tenantId'], 't1')
  for (const query of ['query shoes', '{ unbalanced', 'mutation testing', '{}']) {
    assert.equal(decodeWireEnvelope(post('/api/search', { query })).format, 'json', query)
  }
  assert.equal(decodeWireEnvelope(post('/api/search', [{ query: 'red shoes' }])).format, 'json')
  for (const query of [DOC, '{ me { id } }', 'fragment F on User { id } query { me { ...F } }']) {
    assert.equal(decodeWireEnvelope(post('/api/data', { query })).format, 'graphql-json', query)
  }
  const persisted = { extensions: { persistedQuery: { version: 1, sha256Hash: 'abc' } } }
  assert.equal(decodeWireEnvelope(post('/api/data', persisted)).format, 'graphql-json')
  // A URL path is never a GraphQL hint: a non-document `query` stays plain JSON even on `/graphql`.
  assert.equal(decodeWireEnvelope(post('/graphql', { query: 'shoes' })).format, 'json')
  assert.equal(
    decodeWireEnvelope(post('/api/logs/search', { query: 'reset { cache }' })).format,
    'json',
  )
})

test('GQL-03: +-encoded GET documents decode spaces and patch without %2B syntax breakage', () => {
  const path = '/graphql?query=query+Q+{+user(id:+1)+{+id+}+}&variables=%7B%22a%22%3A+1%7D'
  const tree = decodeWireEnvelope({ method: 'GET', path })
  assert.equal(tree.format, 'graphql-json')
  assert.equal(leafValues(tree)['query.query.arg.id'], 1)
  assert.equal(leafValues(tree)['query.variables.a'], 1)
  assert.equal(encodeWireEnvelope(tree).path, path, 'unpatched GET stays byte-identical')
  const out = encodeWireEnvelope(patchWireSlot(tree, 'query.query.arg.id', 2)).path
  assert.ok(!out.includes('%2B'), out)
  const params = new URL(`http://127.0.0.1${out}`).searchParams
  assert.equal(params.get('query'), 'query Q { user(id: 2) { id } }')
  assert.deepEqual(JSON.parse(params.get('variables')!), { a: 1 })
})

test('GQL-04: every top-level ( opens variable definitions across multi-definition documents', () => {
  const fragFirst = scanGraphqlInlineLiteralSpans(
    'fragment F on T { a } query Q($s: String = "a)b") { user(id: 1) { ...F } }',
    null,
  )
  assert.deepEqual(
    fragFirst.map(sp => [sp.argPath, sp.value]),
    [['id', 1]],
  )
  const multiOpDoc = 'query A { a(x: 1) } query B($lim: Int = 5, $on: Boolean = true) { b(y: "z") }'
  // Literal spans cover the whole document once `operationName` resolves the selection unambiguously.
  assert.deepEqual(
    scanGraphqlInlineLiteralSpans(multiOpDoc, 'B').map(sp => [sp.argPath, sp.value]),
    [
      ['x', 1],
      ['y', 'z'],
    ],
  )
  // Ambiguous (no / unknown `operationName`): nothing would execute, so no inline slot is exposed (fail closed).
  assert.deepEqual(scanGraphqlInlineLiteralSpans(multiOpDoc, null), [])
  assert.deepEqual(scanGraphqlInlineLiteralSpans(multiOpDoc, 'C'), [])
})

test('GQL-05: detection is path-agnostic (document / media type only); GET ?query= / ?extensions= detect cleanly', () => {
  const envelope = { operationName: 'Q', variables: { id: 1 } }
  // No `query` document and no GraphQL media type: no path (`/graphql`, `/metadata`, ...) makes it GraphQL.
  for (const path of [
    '/v1/graphql',
    '/graphql/',
    '/metadata',
    '/v1/metadata',
    '/gql',
    '/files/1/metadata',
  ]) {
    assert.equal(decodeWireEnvelope(post(path, envelope)).format, 'json', path)
    assert.equal(
      decodeWireEnvelope(post(path, { ...envelope, query: DOC })).format,
      'graphql-json',
      path,
    )
  }
  assert.equal(decodeWireEnvelope(post('/api/items/metadata', { query: 'hello' })).format, 'json')
  const getDoc = decodeWireEnvelope({
    method: 'GET',
    path: `/search?query=${encodeURIComponent(DOC)}`,
  })
  assert.equal(getDoc.format, 'graphql-json')
  assert.equal(leafValues(getDoc)['query.query.arg.id'], 1)
  const ext = encodeURIComponent(
    JSON.stringify({ persistedQuery: { version: 1, sha256Hash: 'abc' } }),
  )
  assert.equal(
    decodeWireEnvelope({ method: 'GET', path: `/api?extensions=${ext}` }).format,
    'graphql-json',
  )
  assert.notEqual(
    decodeWireEnvelope({ method: 'GET', path: '/search?query=shoes' }).format,
    'graphql-json',
  )
})

test('GQL-09: string escapes, block strings, and unsafe integers decode losslessly', () => {
  const doc = [
    'query {',
    '  f(tab: "a\tb", uni: "\\u00e9\\u{1F600}", esc: "x\\ny\\"z\\\\",',
    '    block: """',
    '      hello',
    '        world \\""" end',
    '    """,',
    '    big: 9007199254740993, neg: -9007199254740993, huge: 1e400, safe: 42, flt: 1.5)',
    '}',
  ].join('\n')
  const values = Object.fromEntries(
    scanGraphqlInlineLiteralSpans(doc, null).map(sp => [sp.argPath, sp.value]),
  )
  assert.deepEqual(values, {
    tab: 'a\tb',
    uni: 'é😀',
    esc: 'x\ny"z\\',
    block: 'hello\n  world """ end',
    big: '9007199254740993',
    neg: '-9007199254740993',
    huge: '1e400',
    safe: 42,
    flt: 1.5,
  })
  const tree = decodeWireEnvelope(post('/graphql', doc, 'application/graphql'))
  const same = encodeWireEnvelope(patchWireSlot(tree, 'body.args.big', '9007199254740993')).body!
  assert.equal(same, doc, 'unsafe integer lexeme round-trips byte-identically')
  const patched = encodeWireEnvelope(patchWireSlot(tree, 'body.args.safe', 7)).body!
  assert.ok(patched.includes('big: 9007199254740993, neg: -9007199254740993, huge: 1e400, safe: 7'))
  // A spec-invalid escape makes the whole document invalid: no slot is guessed out of it.
  assert.deepEqual(scanGraphqlInlineLiteralSpans('query { f(bad: "\\q", ok: 1) }', null), [])
})

test('GQL-10: non-finite numbers are refused instead of emitting bare NaN / Infinity', () => {
  const tree = decodeWireEnvelope(
    post('/graphql', 'query { f(n: 1, s: "x") { id } }', 'application/graphql'),
  )
  for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
    assert.throws(() => patchWireSlot(tree, 'body.args.n', bad), /non-finite/)
    assert.throws(() => patchWireSlot(tree, 'body.args.s', bad), /non-finite/)
  }
  assert.ok(
    encodeWireEnvelope(patchWireSlot(tree, 'body.args.n', 3)).body!.includes('f(n: 3, s: "x")'),
  )
})

test('GQL-13: deep argument values within the parser nesting budget stay slots; over-budget documents fail closed', () => {
  const deep = `${'{k: '.repeat(20)}"}]{ ignored"${' }'.repeat(20)}`
  const doc = `query { a(deep: ${deep}, after: 7) { id } b(x: 9) { id } }`
  const spans = scanGraphqlInlineLiteralSpans(doc, null)
  assert.deepEqual(
    spans.map(sp => [sp.argPath, sp.value]),
    [
      [['deep', ...Array.from({ length: 20 }, () => 'k')].join('.'), '}]{ ignored'],
      ['after', 7],
      ['x', 9],
    ],
  )
  const overBudget = `query { a(deep: ${'{k: '.repeat(30)}1${' }'.repeat(30)}, after: 7) { id } }`
  assert.deepEqual(scanGraphqlInlineLiteralSpans(overBudget, null), [])
  const tree = decodeWireEnvelope(post('/graphql', { query: doc }))
  const patched = JSON.parse(encodeWireEnvelope(patchWireSlot(tree, 'body.query.arg.x', 10)).body!)
  assert.equal(patched.query, doc.replace('b(x: 9)', 'b(x: 10)'))
})
