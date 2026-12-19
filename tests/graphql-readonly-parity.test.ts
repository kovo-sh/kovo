/**
 * Read-only GraphQL classification parity: the browser boundary plane (`isReadOnlyGraphqlOperation`) and the oracle
 * plane (`isReadOnlyGraphqlRequest` / `stepMutatesState`) both route through the token-level
 * `isReadOnlyGraphqlPayload`, so batched reads, raw-document reads, and keywords inside string literals classify
 * identically on both planes.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  harvestDestructiveReason,
  isReadOnlyGraphqlOperation,
} from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import {
  isReadOnlyGraphqlRequest,
  stepMutatesState,
  stepReadsState,
} from '../src/server/oracle-invariants.ts'
import {
  graphqlMutationRootFields,
  isReadOnlyGraphqlPayload,
} from '../src/server/protocol/graphql-document-ops.ts'

interface ParityCase {
  readonly name: string
  readonly body: string
  readonly readOnly: boolean
}

const json = (value: unknown): string => JSON.stringify(value)

const CASES: readonly ParityCase[] = [
  {
    name: 'named query envelope',
    body: json({ query: 'query Viewer { viewer { id } }' }),
    readOnly: true,
  },
  {
    name: 'shorthand selection set',
    body: json({ query: '{ viewer { id name } }' }),
    readOnly: true,
  },
  { name: 'typename-only shorthand', body: json({ query: '{ __typename }' }), readOnly: true },
  {
    name: 'null operationName and variables',
    body: json({ query: '{ a }', operationName: null, variables: null }),
    readOnly: true,
  },
  {
    name: 'mutation keyword inside a string literal',
    body: json({ query: 'query Q { search(text: "mutation Delete { x }") { id } }' }),
    readOnly: true,
  },
  {
    name: 'mutation keyword inside a block string and a comment',
    body: json({
      query: '# mutation Drop { x }\nquery Q { search(text: """subscription S { y }""") { id } }',
    }),
    readOnly: true,
  },
  {
    name: 'introspection selecting mutationType/subscriptionType',
    body: json({ query: '{ __schema { mutationType { name } subscriptionType { name } } }' }),
    readOnly: true,
  },
  {
    name: 'fragment plus query',
    body: json({ query: 'fragment F on User { id }\nquery Q { viewer { ...F } }' }),
    readOnly: true,
  },
  {
    name: 'batched reads',
    body: json([{ query: 'query A { a }' }, { query: '{ b }', operationName: null }]),
    readOnly: true,
  },
  { name: 'raw document read body', body: 'query Q { viewer { id } }', readOnly: true },
  { name: 'raw shorthand read body', body: '{ viewer { id } }', readOnly: true },
  {
    name: 'mutation envelope',
    body: json({ query: 'mutation M { deleteThing(id: "1") { ok } }' }),
    readOnly: false,
  },
  {
    name: 'subscription envelope',
    body: json({ query: 'subscription S { onEvent { id } }' }),
    readOnly: false,
  },
  {
    name: 'batch with one mutation',
    body: json([{ query: 'query A { a }' }, { query: 'mutation B { b }' }]),
    readOnly: false,
  },
  { name: 'empty batch', body: json([]), readOnly: false },
  {
    name: 'raw document mutation body',
    body: 'mutation M { deleteThing(id: "1") { ok } }',
    readOnly: false,
  },
  {
    name: 'operationName selecting a query beside a mutation',
    body: json({ query: 'query A { a }\nmutation B { b }', operationName: 'A' }),
    readOnly: false,
  },
  {
    name: 'operationName naming a missing operation',
    body: json({ query: 'query A { a }', operationName: 'Z' }),
    readOnly: false,
  },
  {
    name: 'multi-query document without operationName',
    body: json({ query: 'query A { a }\nquery B { b }' }),
    readOnly: true,
  },
  {
    name: 'mutation-keyed envelope',
    body: json({ mutation: 'DeleteUser', variables: {} }),
    readOnly: false,
  },
  {
    name: 'non-object variables',
    body: json({ query: '{ a }', variables: ['x'] }),
    readOnly: false,
  },
  {
    name: 'non-string operationName',
    body: json({ query: '{ a }', operationName: 7 }),
    readOnly: false,
  },
  {
    name: 'persisted-hash-only envelope',
    body: json({ extensions: { persistedQuery: { version: 1, sha256Hash: 'a'.repeat(64) } } }),
    readOnly: false,
  },
  { name: 'malformed JSON envelope', body: '{"query":"mutation M { b }",}', readOnly: false },
  { name: 'malformed JSON batch', body: '[{"query":"{ a }"},]', readOnly: false },
  {
    name: 'unbalanced document',
    body: json({ query: 'query Q { viewer { id }' }),
    readOnly: false,
  },
  {
    name: 'oversized document',
    body: json({ query: `{ ${'a '.repeat(40_000)}}` }),
    readOnly: false,
  },
  { name: 'non-GraphQL form body', body: 'a=1&b=2', readOnly: false },
  { name: 'opaque JSON body', body: json({ payload: 'binary' }), readOnly: false },
  { name: 'empty body', body: '', readOnly: false },
]

/** Oracle-plane step view: JSON bodies arrive parsed in `requestJson`, raw documents in `requestBody`. */
function oracleStep(body: string): { method: string; requestJson?: unknown; requestBody?: string } {
  try {
    return { method: 'POST', requestJson: JSON.parse(body) as unknown, requestBody: body }
  } catch {
    return { method: 'POST', requestBody: body }
  }
}

test('boundary and oracle planes classify every read-only GraphQL shape identically', () => {
  for (const c of CASES) {
    const step = oracleStep(c.body)
    assert.equal(isReadOnlyGraphqlPayload(c.body), c.readOnly, `shared classifier: ${c.name}`)
    assert.equal(isReadOnlyGraphqlOperation(c.body), c.readOnly, `boundary plane: ${c.name}`)
    assert.equal(isReadOnlyGraphqlRequest(step), c.readOnly, `oracle plane: ${c.name}`)
    assert.equal(stepMutatesState(step), !c.readOnly, `oracle stepMutatesState: ${c.name}`)
    assert.equal(stepReadsState(step), c.readOnly, `oracle stepReadsState: ${c.name}`)
  }
})

test('oracle plane: the raw wire requestBody wins over the folded requestJson record, and only POST bodies are GraphQL reads', () => {
  const read = { query: '{ viewer { id } }' }
  // C60-1FILE-ORACLE-INVARIANTS: the record is a fold of the wire text; the wire text is what the server ran.
  assert.equal(
    isReadOnlyGraphqlRequest({
      method: 'POST',
      requestJson: read,
      requestBody: 'mutation M { b }',
    }),
    false,
  )
  assert.equal(
    isReadOnlyGraphqlRequest({
      method: 'POST',
      requestJson: { query: 'mutation M { b }' },
      requestBody: json(read),
    }),
    true,
  )
  assert.equal(isReadOnlyGraphqlRequest({ method: 'PUT', requestJson: read }), false)
  assert.equal(stepMutatesState({ method: 'PUT', requestJson: read }), true)
  assert.equal(isReadOnlyGraphqlOperation(null), false)
  assert.equal(isReadOnlyGraphqlOperation(undefined), false)
})

test('boundary destructive-name scan reads mutation root fields from the token parser and fails closed when unparseable', () => {
  const url = new URL('https://app.example.invalid/graphql')
  const reason = (body: string): string | null =>
    harvestDestructiveReason({ method: 'POST', url, body })
  assert.equal(
    reason(json({ query: 'mutation M { signOut { ok } }' })),
    'harvest_session_destructive',
  )
  assert.equal(
    reason(json({ query: 'mutation M { rename(id: 1) { ok } signOut { ok } }' })),
    'harvest_session_destructive',
  )
  // Destructive-looking words inside a read or a string literal are not mutation root fields.
  assert.equal(reason(json({ query: 'query Q { search(text: "sign out") { id } }' })), null)
  assert.equal(reason(json({ query: 'mutation M { rename(note: "logout") { ok } }' })), null)
  // An unparseable document exposes its full text to the destructive predicate.
  assert.equal(
    reason(json({ query: 'mutation M { signOut { ok }' })),
    'harvest_session_destructive',
  )
})

test('mutation root fields resolve fragment spreads, inline fragments, and aliases to the real root fields', () => {
  const spread = 'mutation M { ...F } fragment F on Mutation { logout { ok } }'
  assert.deepEqual(graphqlMutationRootFields(spread), ['logout'])
  assert.deepEqual(
    graphqlMutationRootFields(
      'mutation M { ... on Mutation { safe: signOut { ok } } rename { ok } }',
    ),
    ['signOut', 'rename'],
  )
  const url = new URL('https://app.example.invalid/graphql')
  const reason = (body: string): string | null =>
    harvestDestructiveReason({ method: 'POST', url, body })
  // Bypass shape: the destructive root field hides behind a named fragment spread.
  assert.equal(reason(json({ query: spread })), 'harvest_session_destructive')
  assert.equal(
    reason(
      json({
        query:
          'mutation M { ...A } fragment A on Mutation { ...B } fragment B on Mutation { signOut }',
      }),
    ),
    'harvest_session_destructive',
  )
  // Clean twins: a benign spread mutation, and a destructive-named fragment spread only by a query, stay clean.
  assert.equal(
    reason(json({ query: 'mutation M { ...F } fragment F on Mutation { rename { ok } }' })),
    null,
  )
  assert.equal(
    reason(
      json({
        query:
          'query Q { ...F } mutation M { rename { ok } } fragment F on Query { logout { ok } }',
        operationName: 'M',
      }),
    ),
    null,
  )
})
