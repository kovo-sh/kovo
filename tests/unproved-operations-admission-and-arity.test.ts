/**
 * What the `open` list keeps in front of the model (Rung 1, `$0`, no internal mocks): inputs nothing declares stay owed,
 * redirects count where a `2xx` never comes, and a route only exploration found stays listed while it refuses someone.
 * Real tap projection, surface ledger, adapter and checkpoint.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ProbedInput } from '../src/server/core/coverage/surface-ledger-types.ts'
import { rootFrontierOf } from '../src/server/engine/coding-swarm/root-surface-facts.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  parseSurfaceCheckpoint,
  surfaceCheckpointOf,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { sentParamsOf } from '../src/server/protocol/sent-params.ts'
import { tappedHop } from './helpers/route-hops.ts'

const A = 'http://app-a.test'
const ROSTER = ['member', 'delegated_admin']

function surface(ledger = new RunSurfaceLedger()) {
  const adapter = new RunSurfaceAdapter({
    ...{ target: A, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: [
      ...ROSTER.map(id => ({ id, authenticated: true })),
      { id: 'anonymous', authenticated: false },
    ],
  })
  let n = 0
  const partsOf = (op: string) => {
    const [method = '', path = ''] = op.split(' ')
    return { method, path }
  }
  return {
    ...{ adapter, ledger },
    /** One tapped answer; `fields` is the JSON body it was sent. */
    send: (
      op: string,
      persona: string,
      status: number,
      { location, fields }: { location?: string; fields?: Record<string, unknown> } = {},
    ) => {
      const { method, path } = partsOf(op)
      const headers = { 'content-type': 'application/json' }
      const body = fields === undefined ? undefined : JSON.stringify(fields)
      const hop = tappedHop({
        ...{ url: `${A}${path}`, method, persona, status, exchangeId: `x${++n}` },
        ...(location === undefined ? {} : { location }),
        ...(body === undefined ? {} : { req: { headers, body } }),
      })
      adapter.recordHop(hop)
      if (body !== undefined)
        adapter.recordSentParams(hop, sentParamsOf({ method, path, headers, body }))
    },
    declare: (op: string, ...names: string[]) => {
      const { method, path } = partsOf(op)
      const paramSlots = names.map(name => ({ name, location: 'body' as const }))
      adapter.seedDeclaredRoutes([{ method, pathTemplate: path, paramSlots }])
    },
    /** The kernel refuted an `input_execution` claim on the body field `name`. */
    refute: (op: string, name: string) => {
      const probedInput: ProbedInput = { kind: 'params', params: [{ plane: 'body', name }] }
      const out = ledger.recordProve({
        ...{ origin: A, ...partsOf(op), oracle: 'xss_stored', persona: 'member' },
        ...{ attestedOwners: [], wireObservedServedIdParams: [], probedInput },
        verdict: { kind: 'kernel_judged', outcome: 'enforced_control' },
        reasonCode: 'public_operation_veto',
      })
      assert.equal(out.kind, 'recorded')
    },
    open: () => adapter.tally().unproved.rows.open,
    ops: () => adapter.tally().unproved.rows.open.map(r => `${r.method} ${r.pathTemplate}`),
    work: () => adapter.tally().openWork,
    untriedServedWrites: () => rootFrontierOf(adapter.tally()).untriedServedWrites,
  }
}

/** `ledger` read back from its own checkpoint. */
function reloaded(ledger: RunSurfaceLedger) {
  const body: unknown = JSON.parse(JSON.stringify(surfaceCheckpointOf(ledger.snapshot())))
  const read = parseSurfaceCheckpoint(body)
  assert.ok(read.kind === 'loaded')
  return read.surface
}

describe('refuting one field of an operation', () => {
  const OP = 'POST /api/nodes'
  const owes = (s: ReturnType<typeof surface>): boolean => {
    const [row] = s.open()
    const isOwed = row?.outstandingProofFamilies.includes('input_execution') === true
    assert.equal(s.work().unprovedInputExecutionCount, isOwed ? 1 : 0)
    return isOwed
  }

  it('leaves input_execution open where nothing declares its fields', () => {
    const s = surface()
    s.send(OP, 'member', 201, { fields: { name: 'v' } })
    s.refute(OP, 'name')
    assert.equal(owes(s), true, 'tags, body or metadataUrl may still be read')
  })

  it('clean twin: closes it under a schema of that one field, and never under one of two', () => {
    const one = surface()
    one.declare(OP, 'name')
    one.send(OP, 'member', 201, { fields: { name: 'v' } })
    assert.equal(owes(one), true)
    one.refute(OP, 'name')
    assert.equal(owes(one), false)
    const two = surface()
    two.declare(OP, 'name', 'metadataUrl')
    two.send(OP, 'member', 201, { fields: { name: 'v' } })
    two.refute(OP, 'name')
    assert.equal(owes(two), true)
    two.refute(OP, 'metadataUrl')
    assert.equal(owes(two), false, 'each declared field was tested')
  })
})

describe('an operation answered only by a redirect', () => {
  const AWAY = 'https://files.test/login?token=abc'

  it('is a header_contract candidate, and no write when it only moves the request on', () => {
    const s = surface()
    s.send('GET /go', 'anonymous', 307, { location: AWAY })
    s.send('POST /moved', 'member', 307, { location: '/v2/moved' })
    assert.deepEqual(
      s.open().map(r => r.personaCoverage),
      ['redirect_only', 'redirect_only'],
    )
    const work = s.work()
    assert.equal(work.unprovedHeaderContractCount, 2)
    assert.deepEqual([work.untriedWritesCount, work.unprovedInputExecutionCount], [0, 0])
    assert.deepEqual(s.untriedServedWrites(), [])
  })

  it('is an untried write once a Post/Redirect/Get answer shows it was carried out', () => {
    for (const status of [302, 303]) {
      const s = surface()
      s.send('POST /orders', 'member', status, { location: '/orders/7' })
      const work = s.work()
      assert.deepEqual([work.untriedWritesCount, work.unprovedHeaderContractCount], [1, 1])
      assert.deepEqual(
        [work.untriedInputExecutionWritesCount, work.unprovedInputExecutionCount],
        [1, 1],
        'the untried ones are among the unproved ones',
      )
      assert.deepEqual(s.untriedServedWrites(), ['POST /orders'])
    }
  })

  it('clean twin: a signed-out bounce to sign-in counts nowhere, and stays one across a checkpoint', () => {
    const s = surface()
    for (const location of ['/login', '/login?next=/orders', '/sso?SAMLRequest=abc&RelayState=x'])
      s.send('POST /orders', 'anonymous', 302, { location })
    const resumed = surface()
    resumed.ledger.restore(reloaded(s.ledger))
    for (const run of [s, resumed]) {
      assert.deepEqual(
        run.open().map(r => r.personaCoverage),
        ['unserved'],
      )
      const work = run.work()
      assert.deepEqual([work.untriedWritesCount, work.unprovedHeaderContractCount], [0, 0])
      assert.deepEqual(run.untriedServedWrites(), [])
    }
  })

  it('keeps what the host read off the full Location, and never the value', () => {
    const s = surface()
    s.send('GET /go', 'anonymous', 302, { location: AWAY })
    s.send('GET /go', 'anonymous', 302, { location: '/login?next=/go' })
    const facts = [
      { relation: 'cross_origin', bounce: 'none' },
      { relation: 'same_origin', bounce: 'sign_in' },
    ]
    const { operations } = reloaded(s.ledger)
    assert.deepEqual(
      operations.flatMap(o => o.answers.map(a => a.redirectTarget)),
      facts,
    )
    assert.ok(!JSON.stringify(operations).includes('abc'))
  })
})

describe('a route only exploration found', () => {
  const OP = 'GET /admin/api-keys'
  const untested = (s: ReturnType<typeof surface>) =>
    s.adapter.frontier().flatMap(i => (i.kind === 'operation' ? [i.untestedPersonas] : []))

  for (const status of [400, 401, 403, 404, 405, 422])
    it(`stays open after a ${status}, naming who has not been tried`, () => {
      const s = surface()
      s.send(OP, 'member', status)
      assert.deepEqual(s.ops(), [OP])
      assert.deepEqual(untested(s), [['delegated_admin', 'anonymous']])
      assert.equal(s.work().unprovedHeaderContractCount, 0, 'nobody was served')
    })

  it('clean twin: a 404 to every persona, or a failure alone, is no row', () => {
    const s = surface()
    for (const persona of [...ROSTER, 'anonymous']) s.send('GET /guess', persona, 404)
    s.send('GET /broken', 'member', 500)
    assert.deepEqual(s.ops(), [])
  })

  it('clean twin: what only a prior run saw is no row until this run is answered there', () => {
    const before = surface()
    before.send(OP, 'member', 403)
    before.send('GET /old', 'member', 200)
    const { operations, mounts } = reloaded(before.ledger)
    const s = surface()
    s.ledger.restore({
      mounts,
      operations: operations.map(o => ({
        ...o,
        answers: o.answers.map(a => ({ ...a, phase: 'prior_run' as const })),
      })),
    })
    assert.deepEqual(s.ops(), [])
    s.send(OP, 'member', 403)
    assert.deepEqual(s.ops(), [OP])
  })
})
