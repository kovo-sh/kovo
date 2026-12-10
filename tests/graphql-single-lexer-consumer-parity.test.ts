/**
 * Single-lexer consumer parity: the protocol codec, the wire-slot codec, the scope policy and request admission all read
 * GraphQL through `core/graphql/lexer.ts` and agree on four adversarial counterexamples. Detection is document/media-type
 * driven (never a URL path such as `/graphql` or `/metadata`), ambiguous multi-op documents fail closed everywhere, and a
 * GraphQL read at admission needs a host-confirmed endpoint: any cold-start POST is a write.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { classifyRequestMutation } from '../src/server/boundary/transport/request-admission.ts'
import { isVerifiedReadOnlyGraphqlQuery } from '../src/server/core/scope/policy.ts'
import {
  graphqlOperationMount,
  parseGraphqlOperationSuffix,
  resolveGraphqlSurface,
} from '../src/server/engine/matrix-sweep-graphql-ops.ts'
import type { GridRoute } from '../src/server/engine/proxy-grid.ts'
import { decodeGraphqlRequest } from '../src/server/protocol/codecs/graphql.ts'
import {
  decodeProtocolRequest,
  inspectGraphqlRequestSlots,
} from '../src/server/protocol/operation-ir.ts'
import { decodeWireEnvelope } from '../src/server/protocol/slot-codec.ts'

const ORIGIN = 'http://127.0.0.1:9'
const JSON_HEADERS = { 'content-type': 'application/json' }

interface Case {
  readonly path: string
  readonly body: string
}

/** (a) stray top-level name before a selection set on a REST route: not an executable document. */
const STRAY_NAME: Case = {
  path: '/api/logs/search',
  body: JSON.stringify({ query: 'reset { cache }' }),
}
/** (b) valid shorthand document on a mount nobody confirmed. */
const COLD_SHORTHAND: Case = {
  path: '/api/logs/search',
  body: JSON.stringify({ query: '{ cache }' }),
}
/** (c) two named queries and no `operationName`: no single operation is executable. */
const AMBIGUOUS: Case = {
  path: '/graphql',
  body: JSON.stringify({ query: 'query A { me { id } } query B { you(id: 1) { id } }' }),
}
/** (d) a `.../metadata` REST route whose `query` is plain text. */
const METADATA_TEXT: Case = {
  path: '/api/items/metadata',
  body: JSON.stringify({ query: 'hello' }),
}

const decode = (c: Case) =>
  decodeProtocolRequest({
    origin: ORIGIN,
    method: 'POST',
    path: c.path,
    headers: JSON_HEADERS,
    body: c.body,
  })
const slotFormat = (c: Case) =>
  decodeWireEnvelope({ method: 'POST', path: c.path, headers: JSON_HEADERS, body: c.body }).format
const policyRead = (c: Case, confirmedEndpoints?: readonly string[]) =>
  isVerifiedReadOnlyGraphqlQuery(
    c.path,
    c.body,
    JSON_HEADERS,
    confirmedEndpoints === undefined ? {} : { confirmedEndpoints, origin: ORIGIN },
  )
const admit = (c: Case, confirmedGraphqlEndpoints?: readonly string[]) =>
  classifyRequestMutation({
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: c.path,
    body: c.body,
    headers: JSON_HEADERS,
    ...(confirmedGraphqlEndpoints === undefined ? {} : { confirmedGraphqlEndpoints }),
  })

describe('graphql single-lexer consumer parity: adversarial counterexamples', () => {
  it('(a) `reset { cache }` is not GraphQL anywhere, even on a confirmed mount', () => {
    assert.equal(
      decodeGraphqlRequest({
        origin: ORIGIN,
        method: 'POST',
        pathTemplate: STRAY_NAME.path,
        query: {},
        headers: JSON_HEADERS,
        bodyText: STRAY_NAME.body,
        bodyJson: JSON.parse(STRAY_NAME.body),
      }),
      null,
    )
    const decoded = decode(STRAY_NAME)
    assert.equal(decoded.transport, 'rest')
    assert.equal(decoded.isReadOperation, false)
    assert.equal(slotFormat(STRAY_NAME), 'json')
    assert.equal(policyRead(STRAY_NAME, [STRAY_NAME.path]), false)
    const admitted = admit(STRAY_NAME, [STRAY_NAME.path])
    assert.equal(admitted.kind, 'http_mutation')
    assert.equal(admitted.isVerifiedGraphqlRead, false)
    assert.equal(admitted.isStateChanging, true)
  })

  it('(b) a cold-start shorthand POST fails closed as a write; only a confirmed endpoint makes it a read', () => {
    assert.equal(policyRead(COLD_SHORTHAND), false)
    assert.equal(policyRead(COLD_SHORTHAND, []), false)
    const cold = admit(COLD_SHORTHAND)
    assert.equal(cold.kind, 'graphql_mutation_or_unverified')
    assert.equal(cold.isVerifiedGraphqlRead, false)
    assert.equal(cold.isStateChanging, true)
    // The conventional mount path is no better than any other path without confirmation.
    const coldMount = admit({ ...COLD_SHORTHAND, path: '/graphql' })
    assert.equal(coldMount.isVerifiedGraphqlRead, false)
    assert.equal(coldMount.isStateChanging, true)
    // Confirmation (not the path name) is what flips it.
    assert.equal(policyRead(COLD_SHORTHAND, [COLD_SHORTHAND.path]), true)
    const confirmed = admit(COLD_SHORTHAND, [COLD_SHORTHAND.path])
    assert.equal(confirmed.kind, 'graphql_readonly_query')
    assert.equal(confirmed.isStateChanging, false)
    assert.equal(slotFormat(COLD_SHORTHAND), 'graphql-json')
  })

  it('(c) two named queries without operationName fail closed identically in codec, slot-codec, policy, admission', () => {
    const decoded = decode(AMBIGUOUS)
    assert.equal(decoded.transport, 'graphql')
    assert.equal(decoded.opId, 'gql:truncated')
    assert.equal(decoded.isReadOperation, false)
    const slots = inspectGraphqlRequestSlots({
      origin: ORIGIN,
      method: 'POST',
      path: AMBIGUOUS.path,
      headers: JSON_HEADERS,
      body: AMBIGUOUS.body,
    })
    assert.equal(slots?.length, 1)
    assert.equal(slots?.[0]?.truncated, true)
    const tree = decodeWireEnvelope({
      method: 'POST',
      path: AMBIGUOUS.path,
      headers: JSON_HEADERS,
      body: AMBIGUOUS.body,
    })
    assert.equal(tree.format, 'graphql-json')
    assert.equal(
      tree.leaves.some(leaf => leaf.path.startsWith('body.query.arg')),
      false,
      'no inline argument slot is exposed out of an ambiguous document',
    )
    assert.equal(policyRead(AMBIGUOUS, [AMBIGUOUS.path]), false)
    const admitted = admit(AMBIGUOUS, [AMBIGUOUS.path])
    assert.equal(admitted.kind, 'graphql_mutation_or_unverified')
    assert.equal(admitted.isStateChanging, true)
    // The same document with an explicit operationName is unambiguous again (selection, not a document ban).
    const named: Case = {
      ...AMBIGUOUS,
      body: JSON.stringify({ ...JSON.parse(AMBIGUOUS.body), operationName: 'B' }),
    }
    assert.equal(decode(named).opId, 'gql:query:you')
    assert.equal(policyRead(named, [named.path]), true)
  })

  it('(d) `/api/items/metadata` with a text query is REST: no `metadata` path hardcoding anywhere', () => {
    const decoded = decode(METADATA_TEXT)
    assert.equal(decoded.transport, 'rest')
    assert.equal(decoded.isReadOperation, false)
    assert.equal(slotFormat(METADATA_TEXT), 'json')
    assert.equal(policyRead(METADATA_TEXT, [METADATA_TEXT.path]), false)
    const admitted = admit(METADATA_TEXT)
    assert.equal(admitted.kind, 'http_mutation')
    assert.equal(admitted.isStateChanging, true)
    // `/metadata` and `/graphql` decode identically: neither path name carries meaning.
    const doc = JSON.stringify({ query: 'query Q { me { id } }' })
    const viaMetadata = decode({ path: '/metadata', body: doc })
    const viaGraphql = decode({ path: '/graphql', body: doc })
    assert.equal(viaMetadata.opId, viaGraphql.opId)
    assert.equal(viaMetadata.isReadOperation, viaGraphql.isReadOperation)
  })

  it('matrix sweep: GraphQL mounts come only from typed `#gql:` suffixes / recorded op mounts, never path names', () => {
    assert.deepEqual(parseGraphqlOperationSuffix('/api/items/metadata#gql:query:item'), {
      transportPath: '/api/items/metadata',
      ops: [{ type: 'Query', field: 'item' }],
    })
    assert.equal(parseGraphqlOperationSuffix('/metadata#item'), null)
    assert.equal(graphqlOperationMount({ file: 'runtime:/api/gql' }), '/api/gql')
    assert.equal(graphqlOperationMount({ file: 'schema/app.graphql' }), null)
    const route = (pathTemplate: string): GridRoute => ({
      routeKey: `${ORIGIN} POST ${pathTemplate}`,
      origin: ORIGIN,
      method: 'POST',
      pathTemplate,
      authSchemes: ['cookie'],
      isMutation: true,
      isAuthInfra: false,
      authoritative: true,
    })
    const surface = resolveGraphqlSurface({
      routes: [
        route('/metadata'),
        route('/api/v2/q#gql:query:a'),
        route('/api/v2/q#gql:mutation:b'),
      ],
      sdlOperations: [{ type: 'Query', field: 'c', file: 'schema.graphql', line: 1 }],
    })
    assert.deepEqual(surface.mounts, ['/api/v2/q'])
    assert.deepEqual(
      surface.operations.map(op => `${op.type}:${op.field}@${op.mount}`),
      ['Mutation:b@/api/v2/q', 'Query:a@/api/v2/q', 'Query:c@/api/v2/q'],
    )
  })
})
