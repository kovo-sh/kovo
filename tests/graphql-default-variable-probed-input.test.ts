/**
 * Which GraphQL argument a settled prove round tested when the document gives its variable a default, or a sibling root
 * field spells the same argument inline (Rung 1, hermetic, `$0`): the wire bodies go through the real host fact log, the
 * production verdict recorder and the surface adapter, and are read back off the board row. No internal mock.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { parseRepoRelativePath } from '../src/server/core/path/repo-relative-path.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { groupSdlDocuments } from '../src/server/discovery/route-ir/graphql-sdl-groups.ts'
import { recordProveVerdict } from '../src/server/engine/coding-swarm/prove-verdict-record.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { routeHopOf } from '../src/server/engine/coding-swarm/swarm-hop-tap.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { changedParamsOf } from '../src/server/protocol/sent-params.ts'
import { protocolOpOf } from '../src/server/verify/coding-prove/prove-request-targets.ts'
import { rootCaller } from './helpers/route-hops.ts'

const ORIGIN = 'http://app-a.test'
const PATH = '/graphql'
const HEADERS = { 'content-type': 'application/json' }
/** The answer that shows `items` was executed, so its schema is bound to the path. */
const ANSWER = '{"data":{"items":[]}}'
const OP = 'POST /graphql#gql:query:items'
const SDL = 'type Item { id: ID } type Query { items(first: Int, search: String): [Item] }'

const WITH_DEFAULTS =
  'query Q($first: Int = 10, $search: String = "") { items(first: $first, search: $search) { id } }'
const WITHOUT_DEFAULTS =
  'query Q($first: Int, $search: String) { items(first: $first, search: $search) { id } }'
const LITERAL =
  'query Q($first: Int, $search: String) { items(first: $first, search: "shoes") { id } }'

type Variables = Readonly<Record<string, unknown>>
const bodyOf = (query: string, variables: Variables) => JSON.stringify({ query, variables })

/** The argument names `probe` changed against `control`, both sending `query`. */
function changedBy(query: string, control: Variables, probe: Variables) {
  const of = (variables: Variables) => ({
    request: { method: 'POST', path: PATH, headers: HEADERS, body: bodyOf(query, variables) },
    custody: { kind: 'unattested' } as const,
  })
  return changedParamsOf(of(probe), of(control))?.map(({ plane, name }) => `${plane}:${name}`)
}

/** The board row of `items` after one settled round per `[control, probe]` pair, every one sending `query`. */
function rowAfter(query: string, ...rounds: readonly (readonly [Variables, Variables])[]) {
  const [ledger, factLog] = [new RunSurfaceLedger(), new HostFactLog()]
  const adapter = new RunSurfaceAdapter({
    ...{ target: ORIGIN, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: [{ id: 'bob', authenticated: true }],
  })
  const file = parseRepoRelativePath('schema.graphql')
  assert.ok(file.kind !== 'rejected')
  adapter.seedDeclaredGraphql(
    groupSdlDocuments([{ rel: 'schema.graphql', code: SDL }]).operations.map(
      ({ field, args, line, schemaGroup }) => ({
        ...{ opType: 'query' as const, field, args, line, declaringFile: file.path, schemaGroup },
      }),
    ),
  )
  let n = 0
  const send = (variables: Variables): string => {
    const exchangeId = `x${++n}`
    const fact = factLog.recordExchange({
      ...{ exchangeId, origin: ORIGIN, method: 'POST', pathAndQuery: PATH, status: 200 },
      ...{ actor: 'bob', requestHeaders: HEADERS, rawRequestBody: bodyOf(query, variables) },
    })
    const hop = routeHopOf(
      {
        requestAuth: 'unattested',
        anonymousCarriers: null,
        ...{ persona: 'bob', proveHop: true, status: 200, exchangeId, pageUrl: `${ORIGIN}${PATH}` },
        req: {
          ...{ method: 'POST', url: `${ORIGIN}${PATH}`, headers: HEADERS },
          body: bodyOf(query, variables),
          round: { kind: 'no_round', reason: 'test' },
          caller: rootCaller(),
          routeStamp: { round: 1, wireRoute: PATH },
        },
        responseHeaders: HEADERS,
        responseBody: ANSWER,
        operationKeyOf: () => fact.operation.operationKey,
        servedIdParamsOf: () => [],
      },
      () => {},
    )
    assert.ok(hop, 'the hop was tapped')
    adapter.recordHop(hop)
    return exchangeId
  }
  const at = { persona: 'bob', method: 'POST', path: PATH, wireRoute: PATH, status: 200 }
  for (const [control, probe] of rounds) {
    const ids = [send(control), send(probe)]
    const request = { method: 'POST', path: PATH, requestHeaders: HEADERS }
    const protocolOp = protocolOpOf({ ...request, requestBody: bodyOf(query, probe) } as never)
    assert.ok(protocolOp !== null, 'the host decodes the operation')
    const outcome: ProofScriptOutcome = {
      ...{ confirmed: false, round: 1, failedStage: 'kernel_prove', oracle: 'xss_stored' },
      ...{ reasonCode: 'public_operation_veto' },
      timeline: ids.map(exchangeId => ({ exchangeId, ...at })),
      decisive: {
        probe: {
          ...{ probeMethod: 'POST', dispatch: '', wireRoute: PATH, probeAnchor: 'tagged' },
          ...{ persona: 'bob', protocolOp, accessDecision: 'observed' },
        },
      },
    }
    const recorder = { ledger, factLog, servedIdParamsOf: () => [], bump: () => {} }
    recordProveVerdict(recorder, outcome, ids[1]!)
  }
  const row = adapter
    .frontier()
    .flatMap(i => (i.kind === 'operation' ? [i.row] : []))
    .find(r => `${r.method} ${r.pathTemplate}` === OP)
  assert.ok(row, OP)
  assert.ok(row.params.kind === 'declared', OP)
  return {
    untested: [...row.params.unsent.names, ...row.params.exploredOnly].map(p => p.name),
    owesInput: row.outstandingProofFamilies.includes('input_execution'),
  }
}

const BASE = { first: 10, search: 'shoes' }
const SEARCH_CHANGED = { first: 10, search: 'payload' }
const FIRST_CHANGED = { first: 99, search: 'shoes' }

describe('a GraphQL argument whose variable has a default in the document', () => {
  it('is the one a round tested when only its value differs', () => {
    assert.deepEqual(changedBy(WITH_DEFAULTS, BASE, SEARCH_CHANGED), ['graphql_arg:search'])
  })

  it('is the one a round tested when the control left it to the default', () => {
    assert.deepEqual(changedBy(WITH_DEFAULTS, {}, { search: 'payload' }), ['graphql_arg:search'])
  })

  it('closes input_execution once each declared argument was tested', () => {
    const row = rowAfter(WITH_DEFAULTS, [BASE, SEARCH_CHANGED], [BASE, FIRST_CHANGED])
    assert.deepEqual(row, { untested: [], owesInput: false })
  })

  it('is not credited when the round sent the same value', () => {
    assert.deepEqual(changedBy(WITH_DEFAULTS, BASE, BASE), [])
    const row = rowAfter(WITH_DEFAULTS, [BASE, BASE])
    assert.deepEqual(row, { untested: ['first', 'search'], owesInput: true })
  })
})

describe('the same GraphQL document without defaults', () => {
  it('names the changed argument and closes once each was tested', () => {
    assert.deepEqual(changedBy(WITHOUT_DEFAULTS, BASE, SEARCH_CHANGED), ['graphql_arg:search'])
    const one = rowAfter(WITHOUT_DEFAULTS, [BASE, SEARCH_CHANGED])
    assert.deepEqual(one, { untested: ['first'], owesInput: true })
    const both = rowAfter(WITHOUT_DEFAULTS, [BASE, SEARCH_CHANGED], [BASE, FIRST_CHANGED])
    assert.deepEqual(both, { untested: [], owesInput: false })
  })

  it('never credits an argument the document writes as a literal', () => {
    assert.deepEqual(changedBy(LITERAL, BASE, SEARCH_CHANGED), [])
    assert.deepEqual(changedBy(LITERAL, BASE, FIRST_CHANGED), ['graphql_arg:first'])
    const row = rowAfter(LITERAL, [BASE, SEARCH_CHANGED])
    assert.deepEqual(row, { untested: ['first', 'search'], owesInput: true })
  })
})

describe('a GraphQL argument a sibling root field spells inline', () => {
  const [control, probe] = [{ id: '7' }, { id: '8' }]

  it('is still the one a round tested through its variable', () => {
    const query = 'query Q($id: ID!) { viewer(id: "1") { id } item(id: $id) { id } }'
    assert.deepEqual(changedBy(query, control, probe), ['graphql_arg:id'])
  })

  it('is not credited when every root field spells it inline', () => {
    const query = 'query Q($id: ID) { viewer(id: "1") { id } item(id: "7") { id } }'
    assert.deepEqual(changedBy(query, control, probe), [])
  })
})
