/**
 * Direct tests of the modules split from `seam-surface-adapter.ts`: the spelling helpers (`surface-spelling.ts`), the
 * full reads (`surface-readings.ts`) and the verdict intake (`prove-verdict-record.ts`). The adapter around them is
 * covered in `seam-surface-adapter-origins.test.ts` and `surface-frontier-operation-parity.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { MethodSiblingFrontier } from '../src/server/engine/coding-swarm/method-sibling-frontier.ts'
import { ParamFrontier } from '../src/server/engine/coding-swarm/param-frontier.ts'
import { recordProveVerdict } from '../src/server/engine/coding-swarm/prove-verdict-record.ts'
import {
  surfaceCoverageOf,
  surfaceTallyOf,
} from '../src/server/engine/coding-swarm/surface-readings.ts'
import {
  hopSpellingOf,
  liveAnswersOf,
  liveExemplarOf,
  publishedSpecKeyOf,
  spelledOperation,
  spellingOf,
  transportOf,
} from '../src/server/engine/coding-swarm/surface-spelling.ts'
import { SourceReadRanges } from '../src/server/engine/coding-swarm/source-read-ranges.ts'
import { servedIdParamsReader } from '../src/server/engine/coding-swarm/served-id-params.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { tappedHop } from './helpers/route-hops.ts'

const TARGET = 'http://app-a.test'

/** A ledger with one answered read and one declared write nobody sent. */
function seededLedger(): RunSurfaceLedger {
  const ledger = new RunSurfaceLedger()
  const read = { origin: TARGET, method: 'GET', path: '/api/docs/7' }
  const sent = ledger.recordExchange({
    ...read,
    persona: 'alice',
    status: 200,
    locationTemplate: null,
    credentialBearing: { kind: 'none' } as const,
    wireObservedServedIdParams: [],
    attestedOwners: [],
    workerId: 'w1',
    roundId: 'r1',
    exchangeId: 'ex-1',
    universe: { kind: 'canonical' },
    authenticated: true,
    liveExemplar: '/api/docs/7',
  })
  assert.equal(sent.kind, 'recorded')
  const write = { origin: TARGET, method: 'POST', path: '/api/docs' }
  assert.equal(ledger.recordDiscovery({ ...write, source: 'declared_spec' }).kind, 'recorded')
  return ledger
}

describe('surface spelling', () => {
  test('a rooted template lands on the target, an absolute one on its own origin, placeholders as spelled', () => {
    const at = (pathTemplate: string) => spellingOf({ method: 'GET', pathTemplate }, TARGET)
    assert.deepEqual(at('/a/{id}'), { origin: TARGET, method: 'GET', path: '/a/{id}' })
    const other = 'http://svc-b.test'
    assert.deepEqual(at(`${other}/a/{id}`), { origin: other, method: 'GET', path: '/a/{id}' })
    assert.deepEqual(at(other), { origin: other, method: 'GET', path: '/' })
  })

  test('a key splits into method and path, and its transport drops the dispatch query', () => {
    assert.deepEqual(spelledOperation('GET /a/:id' as Parameters<typeof spelledOperation>[0]), {
      method: 'GET',
      path: '/a/:id',
    })
    assert.equal(transportOf('POST /rpc?action=run'), 'POST /rpc')
  })

  test('two spec rows on one ledger key stay apart by the query each declares', () => {
    const { key } = seededLedger().snapshot().operations[0]!.identity
    const of = (pathTemplate: string) => publishedSpecKeyOf(key, { method: 'GET', pathTemplate })
    assert.ok(of('/rpc?action=a').startsWith(`${key} `))
    assert.notEqual(of('/rpc?action=a'), of('/rpc?action=b'))
  })

  test('only a canonical 2xx hop with an unscrubbed path is a live exemplar', () => {
    const hop = (status: number, wireRoute: string) =>
      tappedHop({ url: `${TARGET}/a/7`, persona: 'alice', status, exchangeId: 'x', wireRoute })
    assert.equal(liveExemplarOf(hop(200, '/a/7')), '/a/7')
    assert.equal(liveExemplarOf(hop(299, '/a/7')), '/a/7')
    assert.equal(liveExemplarOf(hop(199, '/a/7')), null)
    assert.equal(liveExemplarOf(hop(300, '/a/7')), null)
    assert.equal(liveExemplarOf(hop(200, '/a/:id')), null)
    const forked = {
      ...hop(200, '/a/7'),
      fork: { kind: 'fork', forkId: 'f1', baselineEpoch: { kind: 'unread' } },
    } as const
    assert.equal(liveExemplarOf(forked), null)
    const { origin, method, path } = hopSpellingOf(hop(200, '/a/7'))
    assert.deepEqual([origin, method, path], [TARGET, 'GET', hop(200, '/a/7').surfacePath])
  })

  test('an answer of an earlier session is no live answer', () => {
    const record = seededLedger().snapshot().operations[0]!
    assert.equal(liveAnswersOf(record).length, 1)
    const answers = record.answers.map(a => ({ ...a, phase: 'resumed' as const }))
    assert.deepEqual(liveAnswersOf({ ...record, answers }), [])
  })
})

describe('surface readings', () => {
  const ledger = seededLedger()
  const snapshot = ledger.snapshot()
  const params = new ParamFrontier(ledger)
  const siblings = new MethodSiblingFrontier().read(snapshot.operations, snapshot.mounts)
  test('the tally counts sent, unsent, named and live operations', () => {
    const verbsSent = new Map([['GET', 2]])
    const reading = {
      ...{
        snapshot,
        params,
        siblings,
        personas: ['alice'],
      },
      ...{ unplaced: [], tracedSinks: [], verbsSent },
      sourceReads: new SourceReadRanges(),
    }
    const tally = surfaceTallyOf(reading)
    assert.deepEqual(tally.openWork, {
      untriedWritesCount: 0,
      unsentMutatingCount: 1,
      unsentSourceReadsCount: 0,
      unsettledWritesCount: 0,
      unprovedReadsCount: 1,
      unprovedRedirectsCount: 0,
      unprovedInputExecutionCount: 1,
      unprovedHeaderContractCount: 1,
      unprovedCrossSiteCount: 0,
      unprovedProtocolStateCount: 0,
      unprovedDisclosureCount: 1,
      untriedInputExecutionWritesCount: 0,
      untriedHeaderContractWritesCount: 0,
      unplacedGraphqlCount: 0,
    })
    assert.deepEqual(
      [tally.discovered, tally.wireSent, tally.unsent, tally.live, tally.declaredSpecOps],
      [1, 1, 1, 1, 1],
    )
    assert.deepEqual(tally.verbsSent, { GET: 2 })
    assert.deepEqual(
      tally.open.map(r => `${r.method} ${r.pathTemplate}`),
      ['GET /api/docs/:id', 'POST /api/docs'],
    )
  })

  test('the coverage lists every operation, and the open ones once', () => {
    const read = surfaceCoverageOf({
      ...{
        snapshot,
        params,
        siblings,
        personas: ['alice'],
        unplaced: [],
      },
      sourceReads: new SourceReadRanges(),
    })
    assert.deepEqual(
      read.operations.map(o => [o.op, o.state]),
      [
        ['GET /api/docs/:id', 'acted'],
        ['POST /api/docs', 'unsent'],
      ],
    )
    assert.deepEqual(
      read.open_operations.map(r => [r.pathTemplate, r.personaCoverage]),
      [
        ['/api/docs/:id', 'single_persona_2xx'],
        ['/api/docs', 'unserved'],
      ],
    )
  })
})

describe('verdict intake', () => {
  test('a verdict whose probe the host never recorded is counted, never keyed', () => {
    const ledger = seededLedger()
    const before = JSON.stringify(ledger.snapshot())
    const bumps: string[] = []
    const factLog = new HostFactLog()
    const servedIdParamsOf = servedIdParamsReader(factLog)
    const deps = { ledger, factLog, servedIdParamsOf, bump: (n: string) => void bumps.push(n) }
    const outcome = {
      confirmed: false,
      round: 1,
      failedStage: 'kernel_prove',
      oracle: 'intra_tenant_rbac',
      reasonCode: 'public_operation_veto',
    } as const
    recordProveVerdict(deps, outcome, null)
    recordProveVerdict(deps, outcome, 'ex-unknown')
    const [total, reason] = [
      'surface.prove_outcomes_unkeyed',
      'surface.prove_outcomes_unkeyed.no_recorded_exchange',
    ]
    assert.deepEqual(bumps, [total, reason, total, reason])
    assert.equal(JSON.stringify(ledger.snapshot()), before)
  })
})
