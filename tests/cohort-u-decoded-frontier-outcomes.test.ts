/**
 * What the open work says of two answers their status alone misreads: a GraphQL `200` whose body holds errors, and a form
 * write answered `302` / `303`. Every hop is a real loopback request, decoded by the host fact log's own request codec and
 * read by the real tap, ledger and frontier. No internal mock.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  renderFrontierItem,
  type FrontierItem,
} from '../src/server/engine/coding-swarm/board-frontier.ts'
import {
  ROUTE_LEDGER_FILE,
  RunSurfaceAdapter,
} from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  parseSurfaceCheckpoint,
  surfaceCheckpointOf,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { readLedgerRows } from '../src/server/engine/coding-swarm/source-leads.ts'
import { routeHopOf } from '../src/server/engine/coding-swarm/swarm-hop-tap.ts'
import {
  openOpOf,
  openServedOf,
  untriedWritesOf,
} from '../src/server/engine/coding-swarm/unproved-operations.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { rootCaller } from './helpers/route-hops.ts'

interface Answer {
  readonly status?: number
  readonly location?: string
  readonly json?: unknown
}

const ID_ARG = { plane: 'graphql_arg', name: 'id' } as const

async function surface(t: TestContext) {
  let next: Answer = {}
  const server = createServer((req, res) => {
    const { status = 200, location, json } = next
    req.resume().on('end', () => {
      res.writeHead(status, {
        'content-type': 'application/json',
        ...(location === undefined ? {} : { location }),
      })
      res.end(json === undefined ? '' : JSON.stringify(json))
    })
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  const plane = mkdtempSync(join(tmpdir(), 'kovo-decoded-outcomes-'))
  t.after(() => {
    server.closeAllConnections()
    server.close()
    rmSync(plane, { recursive: true, force: true })
  })
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    ...{ target: origin, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: ['ada', 'bob', 'anonymous'].map(id => ({
      ...{ id, authenticated: id !== 'anonymous', tenant: 't1', role: null },
    })),
  })
  let n = 0
  /** One explore round of one request; returns what the fold opened. */
  const send = async (
    persona: string,
    path: string,
    type: string,
    body: string,
    answer: Answer,
  ) => {
    next = answer
    const headers = { 'content-type': type }
    const url = `${origin}${path}`
    const res = await fetch(url, { method: 'POST', headers, body, redirect: 'manual' })
    const responseBody = await res.text()
    const exchangeId = `x${(n += 1)}`
    const { operationKey } = decodeProtocolRequest({ origin, method: 'POST', path, headers, body })
    const hop = routeHopOf(
      {
        requestAuth: 'unattested',
        anonymousCarriers: null,
        persona,
        req: {
          ...{ url, method: 'POST', headers, body, caller: rootCaller() },
          round: { kind: 'no_round', reason: 'test' },
          routeStamp: { round: 0, wireRoute: path },
        },
        ...{ proveHop: true, status: res.status, pageUrl: url, responseBody, exchangeId },
        responseHeaders: Object.fromEntries(res.headers),
        operationKeyOf: () => operationKey,
        servedIdParamsOf: () => [],
      },
      name => assert.fail(name),
    )
    assert.ok(hop)
    adapter.recordHop(hop)
    adapter.recordSentParams(
      hop,
      ['deleteItem', 'me'].flatMap(field =>
        body.includes(`${field}(id`)
          ? [{ names: [ID_ARG], unread: false, rootField: { opType: 'mutation', field } }]
          : [],
      ),
    )
    const exchange: ExploreScriptExchange = {
      ...{ exchangeId, persona, method: 'POST', path, status: res.status, preview: '' },
      universe: { kind: 'canonical' as const },
      ...{ bytes: responseBody.length, bodyDigest: 'd', foreignCanaryHits: [] },
    }
    return adapter.foldExplore({
      ...{ workerId: 'w1', roundId: `r${n}`, exchanges: [exchange], personaCount: 3, plane },
    })
  }
  const row = () => {
    const [only, ...others] = adapter.tally().open
    assert.ok(only !== undefined && others.length === 0)
    return only
  }
  return {
    ...{ adapter, ledger, plane, row },
    gql: (persona: string, query: string, json: unknown) =>
      send(persona, '/graphql', 'application/json', JSON.stringify({ query }), { json }),
    form: (persona: string, status: number, location: string) =>
      send(persona, '/orders', 'application/x-www-form-urlencoded', 'name=v', { status, location }),
    served: () => openServedOf(adapter.tally().open).map(openOpOf),
    untried: () => untriedWritesOf(adapter.tally().open).map(openOpOf),
    cells: () => {
      const [item] = adapter.frontier() as FrontierItem[]
      return renderFrontierItem(item!, { kind: 'open' }).split('\t')
    },
  }
}

const DELETE = 'mutation { deleteItem(id: 1) { id } }'
const DELETE_OP = 'POST /graphql#gql:mutation:deleteItem'
const denied = (...path: string[]) => ({
  message: 'no',
  ...(path.length > 0 ? { path } : {}),
})

describe('a GraphQL 200 that holds errors', () => {
  for (const [name, json] of [
    ['data is null', { data: null, errors: [denied('deleteItem')] }],
    ['data is absent', { errors: [denied()] }],
    ['the field is missing', { data: {}, errors: [denied()] }],
    [
      'the field is null and named by the error',
      { data: { deleteItem: null }, errors: [denied('deleteItem')] },
    ],
    [
      'the field is null and no error names a path',
      { data: { deleteItem: null }, errors: [denied()] },
    ],
  ] as const)
    it(`is a refusal, not a served 200, when ${name}`, async t => {
      const s = await surface(t)
      await s.gql('ada', DELETE, json)
      assert.deepEqual([s.served(), s.untried()], [[], []])
      assert.equal(openOpOf(s.row()), DELETE_OP, 'it stays listed as open work')
      assert.equal(s.row().personaCoverage, 'unserved')
      assert.deepEqual(s.row().graphqlRefusedPersonas, ['ada'])
      assert.ok(s.cells().includes('answered=ada:200(graphql_errors)'))
      assert.ok(s.cells().includes('refusedPersonas=ada:200(graphql_errors)'))
      assert.equal(s.adapter.tally().live, 0)
    })

  it('does not count __typename as a served field', async t => {
    const s = await surface(t)
    const query = 'mutation { __typename deleteItem(id: 1) { id } }'
    const data = { __typename: 'Mutation', deleteItem: null }
    await s.gql('ada', query, { data, errors: [denied('deleteItem')] })
    assert.deepEqual(s.served(), [])
  })

  it('clean twin: data without errors, or with an empty list, is served', async t => {
    for (const extra of [{}, { errors: [] }]) {
      const s = await surface(t)
      await s.gql('ada', DELETE, { data: { deleteItem: { id: '1' } }, ...extra })
      assert.deepEqual([s.served(), s.untried()], [[DELETE_OP], [DELETE_OP]])
      assert.equal(s.row().graphqlRefusedPersonas, undefined)
      assert.ok(s.cells().includes('answered=ada:200'))
    }
  })

  it('keeps the field a partial answer served, and names the one it did not', async t => {
    const s = await surface(t)
    const data = { mine: { id: '1' }, audit: null }
    await s.gql('ada', '{ mine: me { id } audit { id } }', { data, errors: [denied('audit')] })
    assert.equal(s.served().length, 1)
    const [op] = s.adapter.coverage().operations
    assert.deepEqual(op?.authEvidence[0]?.graphqlErrors, {
      kind: 'partial',
      erroredFields: ['audit'],
    })
  })

  it('reads a null no error names as the field own answer', async t => {
    const s = await surface(t)
    const data = { me: null, audit: null }
    await s.gql('ada', '{ me { id } audit { id } }', { data, errors: [denied('audit')] })
    assert.equal(s.served().length, 1)
  })

  it('sets a refused persona apart from a served one, and never pairs the two as served', async t => {
    const s = await surface(t)
    await s.gql('ada', DELETE, { data: { deleteItem: { id: '1' } } })
    const { facts, prior } = await s.gql('bob', DELETE, { data: null, errors: [denied()] })
    assert.deepEqual(
      facts.map(f => f.kind),
      ['principal_split'],
    )
    assert.equal(s.row().personaCoverage, 'single_persona_2xx')
    assert.deepEqual(
      prior[0]?.sightings.map(x => x.graphqlRefused),
      [undefined],
    )
    const again = await s.gql('bob', DELETE, { data: { deleteItem: { id: '1' } } })
    assert.deepEqual(
      again.prior[0]?.sightings.map(x => [x.persona, x.graphqlRefused]),
      [
        ['ada', undefined],
        ['bob', true],
      ],
    )
    assert.equal(s.row().personaCoverage, 'cross_persona_2xx', 'a later served answer still counts')
    assert.equal(s.row().graphqlRefusedPersonas, undefined)
  })

  it('leaves the arguments of a refused field unexplored until it is served', async t => {
    const s = await surface(t)
    const explored = () =>
      s.ledger.snapshot().operations[0]?.sentParams.map(p => [p.name, p.explored])
    await s.gql('ada', DELETE, { data: null, errors: [denied()] })
    assert.deepEqual(explored(), [['id', false]])
    await s.gql('ada', DELETE, { data: { deleteItem: { id: '1' } } })
    assert.deepEqual(explored(), [['id', true]])
  })

  it('reaches the run ledger file, a lead acquittal and a checkpoint as the same fact', async t => {
    const s = await surface(t)
    await s.gql('ada', DELETE, { data: null, errors: [denied()] })
    const reading = { kind: 'refused', erroredFields: ['deleteItem'] }
    const line = JSON.parse(readFileSync(join(s.plane, ROUTE_LEDGER_FILE), 'utf8')) as object
    assert.deepEqual('graphqlErrors' in line && line.graphqlErrors, reading)
    const { rows } = readLedgerRows(s.plane, 0, () => assert.fail('unparsable'))
    assert.deepEqual(
      rows.map(r => r.answer),
      [{ kind: 'undecided', status: 200 }],
    )
    const saved: unknown = JSON.parse(JSON.stringify(surfaceCheckpointOf(s.ledger.snapshot())))
    const read = parseSurfaceCheckpoint(saved)
    assert.ok(read.kind === 'loaded')
    assert.deepEqual(read.surface.operations[0]?.answers[0]?.graphqlErrors, reading)
  })
})

describe('a form write answered by a redirect', () => {
  for (const status of [302, 303])
    it(`is a served write on a ${status} to the page it made`, async t => {
      const s = await surface(t)
      await s.form('ada', status, '/orders/7')
      assert.deepEqual(s.untried(), ['POST /orders'])
      assert.equal(s.adapter.tally().openWork.untriedWritesCount, 1)
      assert.deepEqual(s.row().actedBasis, { kind: 'prg_write_3xx' })
    })

  it('is none on a redirect to a sign-in, signed in or not', async t => {
    for (const persona of ['ada', 'anonymous']) {
      const s = await surface(t)
      await s.form(persona, 302, '/login?next=%2Forders')
      assert.deepEqual(s.untried(), [], persona)
      assert.deepEqual(s.row().actedBasis, { kind: 'not_acted' })
      assert.deepEqual(s.row().answeringPersonas, { [persona]: [302] }, 'the raw answer stays')
    }
  })

  it('owes an access verdict, and names each persona whose write it answered that none judged', async t => {
    const s = await surface(t)
    await s.form('ada', 303, '/orders/7')
    await s.form('bob', 303, '/orders/8')
    const judge = (persona: string) =>
      s.ledger.recordProve({
        ...{ origin: s.row().origin, method: 'POST', path: '/orders', persona },
        ...{ oracle: 'intra_tenant_rbac', attestedOwners: [], wireObservedServedIdParams: [] },
        verdict: { kind: 'kernel_judged', outcome: 'enforced_control' },
        reasonCode: 'public_operation_veto',
      })
    const owesAccess = () => s.row().outstandingProofFamilies.includes('authz')
    assert.equal(owesAccess(), true)
    judge('ada')
    assert.equal(owesAccess(), false)
    assert.deepEqual(s.row().accessOpen, [{ persona: 'bob', reason: 'unjudged' }])
    judge('bob')
    assert.deepEqual([owesAccess(), s.row().accessOpen], [false, undefined])
  })
})
