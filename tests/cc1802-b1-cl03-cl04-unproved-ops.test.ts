/**
 * What a refutation and a sign-in bounce leave on the open list (Rung 1, hermetic, `$0`, `<5s`): real tap projection,
 * surface adapter, ledger and board rows.
 *   - a refuted input claim rules out its own oracle's sink: the parameter stays owed and names that oracle (`testedBy`);
 *     a confirmation closes the family;
 *   - a route the host itself signed in on owes `protocol_state` though it only bounced this run's requests.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ProofSettlementState } from '../src/server/core/coverage/surface-ledger-types.ts'
import { renderFrontierItem } from '../src/server/engine/coding-swarm/board-frontier.ts'
import { seedAuthCustodyRoutes } from '../src/server/engine/coding-swarm/mounted-source-spelling.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  parseSurfaceCheckpoint,
  surfaceCheckpointOf,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { openOpOf } from '../src/server/engine/coding-swarm/unproved-operations.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { paramNamesOf } from '../src/server/protocol/param-name.ts'
import { type HopSpec, tappedHop } from './helpers/route-hops.ts'

const APP = 'http://app-a.test'
const EVERY = ['authz', 'input_execution', 'header_contract']
const REFUTED: ProofSettlementState = { kind: 'kernel_judged', outcome: 'enforced_control' }
const CONFIRMED: ProofSettlementState = { kind: 'confirmed', receiptId: 'rc' }

function surface(ledger = new RunSurfaceLedger()) {
  const adapter = new RunSurfaceAdapter({
    ...{ target: APP, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: [
      { id: 'mia', authenticated: true },
      { id: 'anon', authenticated: false },
    ],
  })
  let n = 0
  const partsOf = (op: string) => {
    const [method = '', path = ''] = op.split(' ')
    return { method, path }
  }
  const row = (op: string) => adapter.tally().open.find(r => openOpOf(r) === op)
  return {
    ...{ adapter, ledger, row },
    send: (
      op: string,
      persona: string,
      status: number,
      answer: Pick<HopSpec, 'location' | 'setCookie'> = {},
    ) => {
      const { method, path } = partsOf(op)
      const sent = { url: `${APP}${path}`, method, persona, status, exchangeId: `x${++n}` }
      adapter.recordHop(tappedHop({ ...sent, ...answer }))
    },
    declare: (op: string, ...names: string[]) => {
      const { method, path } = partsOf(op)
      const paramSlots = names.map(name => ({ name, location: 'query' as const }))
      adapter.seedDeclaredRoutes([
        { method, pathTemplate: path, paramSlots, paramRead: 'whole' as const },
      ])
    },
    judge: (op: string, oracle: string, verdict: ProofSettlementState, ...names: string[]) => {
      const { kind } = ledger.recordProve({
        ...{ origin: APP, ...partsOf(op), oracle, persona: 'mia', verdict },
        ...{ attestedOwners: [], wireObservedServedIdParams: [] },
        reasonCode: verdict.kind === 'confirmed' ? 'confirmed' : 'public_operation_veto',
        probedInput: { kind: 'params', params: paramNamesOf('query', names) },
      })
      assert.equal(kind, 'recorded')
    },
    owed: (op: string): readonly string[] => row(op)?.outstandingProofFamilies ?? [],
    /** The `testedBy=` cell of the board row (`undefined`: it has none). */
    testedCell: (op: string) =>
      adapter
        .frontier()
        .flatMap(i => (i.kind === 'operation' && openOpOf(i.row) === op ? [i] : []))
        .flatMap(i => renderFrontierItem(i, { kind: 'open' }).split('\t'))
        .find(cell => cell.startsWith('testedBy=')),
  }
}

describe('a refuted input claim', () => {
  const OP = 'GET /search'
  const EVERY_READ = [...EVERY, 'disclosure']

  it('TP: leaves its parameter open for the other input sinks, and says which oracle tried it', () => {
    const s = surface()
    s.declare(OP, 'q')
    s.send(OP, 'mia', 200)
    s.judge(OP, 'query_differential', REFUTED, 'q')
    assert.deepEqual(s.owed(OP), EVERY_READ)
    assert.equal(s.testedCell(OP), 'testedBy=query_differential(query:q)')
    const { params } = s.row(OP) ?? assert.fail(OP)
    assert.ok(params.kind === 'declared')
    assert.deepEqual(params.tested, [
      { plane: 'query', name: 'q', sources: ['openapi'], testedBy: ['query_differential'] },
    ])
    assert.equal(s.adapter.tally().openWork.unprovedInputExecutionCount, 1)
    assert.ok(!s.row(OP)?.untriedProofFamilies.includes('input_execution'), 'tried, still owed')
  })

  it('TP: several oracles are each named once, across a checkpoint too', () => {
    const s = surface()
    s.declare(OP, 'q', 'sort')
    s.send(OP, 'mia', 200)
    s.judge(OP, 'query_differential', REFUTED, 'q', 'sort')
    s.judge(OP, 'xss_reflected', REFUTED, 'q')
    s.judge(OP, 'xss_reflected', REFUTED, 'q')
    const cell = 'testedBy=query_differential(query:q,query:sort);xss_reflected(query:q)'
    assert.equal(s.testedCell(OP), cell)
    const saved: unknown = JSON.parse(JSON.stringify(surfaceCheckpointOf(s.ledger.snapshot())))
    const read = parseSurfaceCheckpoint(saved)
    assert.ok(read.kind === 'loaded')
    const resumed = surface(new RunSurfaceLedger())
    resumed.ledger.restore(read.surface)
    resumed.declare(OP, 'q', 'sort')
    assert.equal(resumed.testedCell(OP), cell)
    assert.deepEqual(resumed.owed(OP), EVERY_READ)
  })

  it('clean twin: a confirmation closes the family, and no other', () => {
    const s = surface()
    s.declare(OP, 'q')
    s.send(OP, 'mia', 200)
    s.judge(OP, 'xss_reflected', REFUTED, 'q')
    s.judge(OP, 'query_differential', CONFIRMED, 'q')
    assert.deepEqual(s.owed(OP), ['authz', 'header_contract', 'disclosure'])
  })

  it('clean twin: a verdict of another family names no input oracle, and a refuted header claim still closes', () => {
    const s = surface()
    s.declare(OP, 'q')
    s.send(OP, 'mia', 200)
    s.judge(OP, 'header_contract', REFUTED, 'q')
    assert.equal(s.testedCell(OP), undefined)
    assert.deepEqual(s.owed(OP), ['authz', 'input_execution', 'disclosure'])
  })
})

describe('a route the host itself signed in on', () => {
  const LOGIN = 'POST /session'
  const BOUNCE = { location: '/login' }

  function custodied() {
    const s = surface()
    const custody = new HostFactLog({}).authCustody()
    const target = { origin: APP, method: 'POST', path: '/session' }
    assert.equal(seedAuthCustodyRoutes(s.ledger, custody, [target], [APP]), 1)
    return s
  }

  it('TP: owes protocol_state though it only bounced this run, until a verdict on it', () => {
    const s = custodied()
    s.send(LOGIN, 'anon', 302, BOUNCE)
    assert.equal(s.row(LOGIN)?.personaCoverage, 'unserved')
    assert.deepEqual(s.owed(LOGIN), [...EVERY, 'protocol_state'])
    assert.equal(s.adapter.tally().openWork.unprovedProtocolStateCount, 1)
    s.judge(LOGIN, 'serial_twin_race', REFUTED)
    assert.deepEqual(s.owed(LOGIN), EVERY)
  })

  it('TP: asks it once where an answer issued a credential as well', () => {
    const s = custodied()
    s.send(LOGIN, 'anon', 302, { location: '/home', setCookie: 'sid=issued-1; Path=/; HttpOnly' })
    assert.deepEqual(s.owed(LOGIN), [...EVERY, 'cross_site', 'protocol_state'])
  })

  it('clean twin: the same bounce on a route the host never signed in on asks the three alone', () => {
    const s = custodied()
    s.send('POST /orders', 'anon', 302, BOUNCE)
    assert.deepEqual(s.owed('POST /orders'), EVERY)
  })
})
