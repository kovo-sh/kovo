/**
 * An explore round opens every differential its operations hold, whichever lane drew the answers first: a split a floor,
 * proof-round or direct-send hop already saw is one lead and one fact of the next round there, each once. The hops alone
 * post nothing (a proof's own controls are no new work). Hermetic, `$0`, < 5s.
 */
import { confirmedOn } from './helpers/attested-operation.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { RUN_SESSION_CALLER } from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import { renderRouteLedgerDiff } from '../src/server/engine/coding-swarm/kovo-run-diff.ts'
import { proveDispositionOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import type { WireAnomaly } from '../src/server/engine/coding-swarm/seam-surface-anomaly.ts'
import { tappedHop, type HopSpec } from './helpers/route-hops.ts'

const TARGET = 'http://app-a.test'
const PATH = '/api/reports/7'
const OP = 'GET /api/reports/:id'

type Lane = Pick<HopSpec, 'round' | 'req' | 'proveHop'>
const PROOF: Lane = { round: 1 }
/** The three lanes `routeHopOf` settles at once, each as the host really stamps it. */
const LANES: readonly (readonly [name: string, lane: Lane, handle: string])[] = [
  ['proof round', PROOF, 'w1:prove-r1'],
  ['direct send', { proveHop: false, req: { routeStamp: undefined } }, 'w1:send'],
  [
    'floor',
    { proveHop: false, req: { caller: RUN_SESSION_CALLER, routeStamp: undefined } },
    'floor:floor',
  ],
]

type Send = readonly [persona: string, status: number, method?: string]

function harness(t: TestContext) {
  const plane = mkdtempSync(join(tmpdir(), 'kovo-proof-seen-'))
  t.after(() => rmSync(plane, { recursive: true, force: true }))
  const posted: WireAnomaly[] = []
  const counters: string[] = []
  const adapter = new RunSurfaceAdapter({
    target: TARGET,
    ledger: new RunSurfaceLedger(),
    counter: name => void counters.push(name),
    personas: ['admin', 'member'].map(id => ({ id, authenticated: true })),
    onAnomaly: a => void posted.push(a),
  })
  let n = 0
  const hop = ([persona, status, method = 'GET']: Send, lane: Lane) => {
    const exchangeId = `x${(n += 1)}`
    const sent = { url: `${TARGET}${PATH}`, workerId: 'w1', persona, status, method, exchangeId }
    const h = tappedHop({ ...sent, ...lane })
    adapter.recordHop(h)
    return h
  }
  const explore = (roundId: string, sends: readonly Send[]) => {
    const exchanges = sends.map(s => {
      const { exchangeId, persona, status, method } = hop(s, { round: 0 })
      const body = {
        ...{ bytes: 2, preview: '{}', bodyDigest: `sha256:${exchangeId}` },
        universe: { kind: 'canonical' as const },
      }
      return { exchangeId, persona, status, method, path: PATH, ...body, foreignCanaryHits: [] }
    })
    return adapter.foldExplore({ workerId: 'w1', roundId, exchanges, personaCount: 2, plane })
  }
  return { adapter, posted, counters, hop, explore }
}

describe('an enforcing split a non-explore hop saw first', () => {
  for (const [name, lane, handle] of LANES)
    test(`${name}: one lead and one fact on the next round, neither again`, t => {
      const { posted, hop, explore } = harness(t)
      const sends: readonly Send[] = [
        ['admin', 200],
        ['member', 403],
      ]
      for (const s of sends) hop(s, lane)
      assert.equal(posted.length, 0, 'the hops alone post nothing')

      assert.equal(
        renderRouteLedgerDiff(explore('r1', sends)),
        `${OP}: principal status split (admin 200 ${handle}, member 403 ${handle})`,
      )
      assert.deepEqual(
        posted.map(a => [a.kind, a.route, a.exchangeIds]),
        [['principal_split', OP, ['x1', 'x2']]],
      )
      assert.deepEqual(posted[0]!.origin, { kind: 'round', workerId: 'w1', roundId: 'r1' })
      assert.deepEqual(explore('r2', sends).facts, [])
      assert.equal(posted.length, 1)
    })

  test('the lead and the fact match what explore-first opens', t => {
    const sends: readonly Send[] = [
      ['admin', 200],
      ['member', 403],
    ]
    const proofFirst = harness(t)
    for (const s of sends) proofFirst.hop(s, PROOF)
    const exploreFirst = harness(t)
    const kindsOf = (h: ReturnType<typeof harness>) => ({
      facts: h.explore('r1', sends).facts.map(f => [f.kind, f.route]),
      leads: h.posted.map(a => [a.kind, a.route, a.exchangeIds]),
    })
    assert.deepEqual(kindsOf(proofFirst), kindsOf(exploreFirst))
  })

  test('half drawn by a proof, half by a round: the round opens it', t => {
    const { posted, hop, explore } = harness(t)
    hop(['admin', 200], PROOF)
    assert.deepEqual(
      explore('r1', [['member', 403]]).facts.map(f => f.kind),
      ['principal_split'],
    )
    assert.deepEqual(
      posted.map(a => a.origin),
      [{ kind: 'round', workerId: 'w1', roundId: 'r1' }],
    )
  })

  test('a two-persona 2xx write a proof made opens on the next round', t => {
    const { posted, hop, explore } = harness(t)
    hop(['admin', 200, 'DELETE'], PROOF)
    hop(['member', 200, 'DELETE'], PROOF)
    explore('r1', [['member', 200, 'DELETE']])
    assert.deepEqual(
      posted.map(a => a.kind),
      ['multi_persona_write'],
    )
  })

  test('an operation a confirmation already settled opens no lead', t => {
    const { adapter, posted, hop, explore } = harness(t)
    adapter.settleProve(
      proveDispositionOf(
        { oracle: 'cross_tenant_read' },
        { ...confirmedOn(OP), probeOrigin: TARGET },
      ),
    )
    hop(['admin', 200], PROOF)
    hop(['member', 403], PROOF)
    explore('r1', [['member', 403]])
    assert.deepEqual(posted, [])
  })
})

describe('clean twin', () => {
  for (const status of [200, 403])
    test(`uniform ${status} answers open nothing on any lane`, t => {
      const { posted, counters, hop, explore } = harness(t)
      for (const [, lane] of LANES) for (const p of ['admin', 'member']) hop([p, status], lane)
      const delta = explore('r1', [
        ['admin', status],
        ['member', status],
      ])
      assert.deepEqual([delta.facts, posted], [[], []])
      assert.ok(!counters.includes('wire_lead.posted'))
    })
})
