/**
 * Wire request-target vs operation-IR identity: a synthetic opKey suffix (`#gql:` / `#next-action:` / `#trpc:` / ...)
 * is an operation identity and must never reach the wire. Covers the pure `translateSyntheticWireTarget` primitive and
 * both wire egress entrypoints: live `toBrokerRequest` and the verification RPC bridge `parseHttpArgs`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { toBrokerRequest, type V9EgressCtx } from '../src/server/engine/live-egress.ts'
import type { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'
import {
  SyntheticWireTargetError,
  translateSyntheticWireTarget,
} from '../src/server/protocol/wire-target.ts'
import { VerifyRpcServer } from '../src/server/verify/rpc/verify-rpc.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4010'
const ACTION_ID = 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678'
const GQL_BODY = JSON.stringify({ query: 'query Q { tables { id } }', variables: {} })

describe('translateSyntheticWireTarget (pure)', () => {
  test('#gql: suffix is stripped and a POST with a document passes', () => {
    const out = translateSyntheticWireTarget({
      method: 'POST',
      path: '/graphql#gql:query:tables',
      body: GQL_BODY,
    })
    assert.ok(out.ok)
    assert.equal(out.path, '/graphql')
    assert.deepEqual(out.translated, { protocol: 'gql', opId: 'query:tables' })
  })

  test('#gql: POST without a GraphQL document fails closed with a clean-path hint', () => {
    for (const body of [undefined, '', '{"variables":{}}', '[]']) {
      const out = translateSyntheticWireTarget({
        method: 'POST',
        path: '/graphql#gql:mutation:dropTable',
        body,
      })
      assert.equal(out.ok, false)
      if (out.ok) continue
      assert.equal(out.errorCode, 'SYNTHETIC_OPKEY_NEEDS_GQL_BODY')
      assert.match(out.hint, /POST \/graphql /)
      assert.doesNotMatch(out.hint, /#gql:mutation:dropTable/)
    }
  })

  test('#gql: routes to the observed mount (opId or bare field key) and keeps a query string', () => {
    const idx = new Map([['query:tables', '/metadata']])
    const out = translateSyntheticWireTarget({
      method: 'GET',
      path: '/graphql?x=1#gql:query:tables',
      graphqlMountIndex: idx,
    })
    assert.ok(out.ok)
    assert.equal(out.path, '/metadata?x=1')
    const bare = translateSyntheticWireTarget({
      method: 'POST',
      path: '/graphql#gql:tables',
      body: GQL_BODY,
      graphqlMountIndex: new Map([['tables', '/metadata']]),
    })
    assert.ok(bare.ok)
    assert.equal(bare.path, '/metadata')
  })

  test('#next-action: injects the Next-Action header unless the caller set one', () => {
    const out = translateSyntheticWireTarget({
      method: 'POST',
      path: `/dash#next-action:${ACTION_ID.toUpperCase()}`,
    })
    assert.ok(out.ok)
    assert.equal(out.path, '/dash')
    assert.equal(out.headers['Next-Action'], ACTION_ID)
    const explicit = translateSyntheticWireTarget({
      method: 'POST',
      path: `/dash#next-action:${ACTION_ID}`,
      headers: { 'next-action': 'f'.repeat(40) },
    })
    assert.ok(explicit.ok)
    assert.deepEqual(explicit.headers, { 'next-action': 'f'.repeat(40) })
  })

  test('every canonical opId family is stripped; a trailing query folds back onto the path', () => {
    const t = translateSyntheticWireTarget({
      method: 'GET',
      path: '/api/trpc/user.byId#trpc:user.byId?input=%7B%7D',
    })
    assert.ok(t.ok)
    assert.equal(t.path, '/api/trpc/user.byId?input=%7B%7D')
    const canonical: ReadonlyArray<readonly [string, string, string]> = [
      ['/rpc#jsonrpc:user.get', 'jsonrpc', 'user.get'],
      ['/ws#msg:subscribe', 'msg', 'subscribe'],
      ['/socket.io/?EIO=4#ns:/admin|event:join', 'ns', '/admin|event:join'],
      ['/socket.io/?EIO=4#engineio:ping', 'engineio', 'ping'],
      ['/upload#oversized_body', 'oversized_body', ''],
    ]
    for (const [p, protocol, opId] of canonical) {
      const out = translateSyntheticWireTarget({ method: 'GET', path: p })
      assert.ok(out.ok)
      assert.equal(out.path, p.slice(0, p.indexOf('#')))
      assert.deepEqual(out.translated, { protocol, opId })
    }
  })

  test('non-canonical families, a later opId behind an unknown fragment, and trailing fragments stay untouched', () => {
    for (const p of ['/ws#ws:subscribe', '/x#foo#gql:query:a', '/graphql#gql:query:a?x=1#y']) {
      const out = translateSyntheticWireTarget({ method: 'GET', path: p })
      assert.ok(out.ok)
      assert.equal(out.path, p)
      assert.equal(out.translated, null)
    }
  })

  test('unknown #fragment is left untouched (broker admission rejects it); malformed opIds fail closed', () => {
    const out = translateSyntheticWireTarget({ method: 'GET', path: '/x#foo' })
    assert.ok(out.ok)
    assert.equal(out.path, '/x#foo')
    assert.equal(out.translated, null)
    const badAction = translateSyntheticWireTarget({
      method: 'POST',
      path: '/x#next-action:not-hex',
    })
    assert.equal(badAction.ok, false)
    if (!badAction.ok) assert.equal(badAction.errorCode, 'SYNTHETIC_OPKEY_MALFORMED')
  })
})

function egress(catalog?: Pick<WireTemplateCatalog, 'list'>) {
  return {
    run: { id: 'run-wire-target', scopeRevision: 1 },
    assignmentId: 'run-wire-target-a1',
    grant: makeLabGrant(ORIGIN, { tier: 3 }),
    secrets: [],
    ...(catalog ? { wireCatalog: catalog } : {}),
  } as unknown as Pick<V9EgressCtx, 'run' | 'assignmentId' | 'grant' | 'secrets' | 'wireCatalog'>
}

describe('entrypoint 1: live toBrokerRequest', () => {
  test('#gql: with an empty query record still strips the suffix', () => {
    const { brokerReq } = toBrokerRequest(
      egress(),
      {
        origin: ORIGIN,
        method: 'POST',
        path: '/graphql#gql:query:tables',
        headers: {},
        query: {},
        body: GQL_BODY,
      },
      () => {},
    )
    assert.equal(brokerReq.pathAndQuery, '/graphql')
  })

  test('#gql: routes to the mount observed on captured exemplars; an ambiguous opId keeps the base path', () => {
    const exemplars = [
      { origin: ORIGIN, path: '/metadata', operationKey: 'POST /metadata#gql:query:tables' },
      { origin: ORIGIN, path: '/metadata', operationKey: 'POST /metadata#gql:query:rows' },
      { origin: ORIGIN, path: '/graphql', operationKey: 'POST /graphql#gql:query:rows' },
    ]
    const catalog = { list: () => exemplars } as unknown as Pick<WireTemplateCatalog, 'list'>
    const send = (path: string) =>
      toBrokerRequest(
        egress(catalog),
        { origin: ORIGIN, method: 'POST', path, headers: {}, body: GQL_BODY },
        () => {},
      ).brokerReq.pathAndQuery
    assert.equal(send('/graphql#gql:query:tables'), '/metadata')
    assert.equal(send('/graphql#gql:query:rows'), '/graphql')
  })

  test('#next-action: sets the Next-Action header; POST #gql: without a body throws an actionable error', () => {
    const { brokerReq } = toBrokerRequest(
      egress(),
      {
        origin: ORIGIN,
        method: 'POST',
        path: `/dash#next-action:${ACTION_ID}`,
        headers: {},
        body: '[]',
      },
      () => {},
    )
    assert.equal(brokerReq.pathAndQuery, '/dash')
    assert.equal(brokerReq.headers?.['Next-Action'], ACTION_ID)
    assert.throws(
      () =>
        toBrokerRequest(
          egress(),
          { origin: ORIGIN, method: 'POST', path: '/graphql#gql:query:tables', headers: {} },
          () => {},
        ),
      (err: unknown) =>
        err instanceof SyntheticWireTargetError && err.code === 'SYNTHETIC_OPKEY_NEEDS_GQL_BODY',
    )
  })

  test('unknown #foo is left for broker admission', () => {
    const { brokerReq } = toBrokerRequest(
      egress(),
      { origin: ORIGIN, method: 'GET', path: '/x#foo', headers: {} },
      () => {},
    )
    assert.equal(brokerReq.pathAndQuery, '/x#foo')
  })
})

describe('entrypoint 2: verify RPC parseHttpArgs', () => {
  const rpc = new VerifyRpcServer({
    broker: {} as RequestBroker,
    grant: makeLabGrant(ORIGIN, { tier: 3 }),
    runId: 'run-wire-target-rpc',
    assignmentId: 'asg-wire-target',
    targetOrigins: [ORIGIN],
  })
  const parse = (args: Record<string, unknown>) =>
    (
      rpc as unknown as {
        parseHttpArgs(a: Record<string, unknown>): {
          brokerRequest: { pathAndQuery: string; headers?: Record<string, string> }
          requestMeta: { pathAndQuery: string }
        }
      }
    ).parseHttpArgs(args)

  test('#gql: (empty query arg) strips to the wire path in both broker request and transcript meta', () => {
    const out = parse({
      origin: ORIGIN,
      method: 'POST',
      path: '/graphql#gql:query:tables',
      query: {},
      body: GQL_BODY,
    })
    assert.equal(out.brokerRequest.pathAndQuery, '/graphql')
    assert.equal(out.requestMeta.pathAndQuery, '/graphql')
  })

  test('#next-action: via a full url sets Next-Action; POST #gql: without a document fails closed', () => {
    const out = parse({
      url: `${ORIGIN}/dash#next-action:${ACTION_ID}`,
      method: 'POST',
      body: '[]',
    })
    assert.equal(out.brokerRequest.pathAndQuery, '/dash')
    assert.equal(out.brokerRequest.headers?.['Next-Action'], ACTION_ID)
    assert.throws(
      () => parse({ origin: ORIGIN, method: 'POST', path: '/graphql#gql:query:tables' }),
      /SYNTHETIC_OPKEY_NEEDS_GQL_BODY/,
    )
  })

  test('unknown #foo is left untouched', () => {
    assert.equal(
      parse({ origin: ORIGIN, method: 'GET', path: '/x#foo' }).brokerRequest.pathAndQuery,
      '/x#foo',
    )
  })
})
