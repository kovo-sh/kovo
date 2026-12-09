import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  HostCompletionGate,
  HostCoverageLedger,
} from '../src/server/core/coverage/host-coverage-ledger.ts'
import {
  llmRankServedFirst,
  orderObligationsByDiversity,
  selectDiverseNextObligation,
  type PrioritizedObligation,
} from '../src/server/core/coverage/obligation-priority.ts'
import {
  buildAdvisorySurfaceMap,
  selectBackstopUntouchedFamilies,
} from '../src/server/engine/coding-swarm/advisory-surface-map.ts'
import { MinimalSwarmBoard } from '../src/server/engine/coding-swarm/board.ts'
import {
  type SwarmCoveragePort,
  yieldToCoverage,
} from '../src/server/engine/coding-swarm/coverage-yield.ts'

const row = (
  key: string,
  pathTemplate: string,
  attempts: number,
  tier: 0 | 1 | 2 = 0,
  method = 'GET',
): PrioritizedObligation => ({ key, method, pathTemplate, tier, attempts })

describe('LLM route triage rank is the primary claim key (after anti-pileup)', () => {
  // Family A: the model's #1 family, already explored twice. Family B: unranked boilerplate, never attempted.
  const a = row('a', '/api/v1/a', 2)
  const b = row('b', '/api/v1/b', 0)
  const ranks = new Map([['/api/v1/a', 0]])

  it('an attempted rank-0 family beats a 0-attempt unranked (or lower-ranked) family', () => {
    assert.equal(selectDiverseNextObligation([a, b], [a, b], [], ranks)?.key, 'a')
    const lowerRanked = new Map([...ranks, ['/api/v1/b', 14]])
    assert.equal(selectDiverseNextObligation([b, a], [a, b], [], lowerRanked)?.key, 'a')
    // Rank also beats the keyword tier: a tier-2 rank-0 row is served before a tier-0 unranked row.
    const a2 = { ...a, tier: 2 as const }
    assert.equal(selectDiverseNextObligation([a2, b], [a2, b], [], ranks)?.key, 'a')
    assert.deepEqual(
      orderObligationsByDiversity([b, a2], [a2, b], ranks).map(o => o.key),
      ['a', 'b'],
    )
    assert.equal(llmRankServedFirst(a, [a, b], ranks), true, 'served ahead of round-robin')
    assert.equal(llmRankServedFirst(b, [a, b], ranks), false, 'unranked pick is not rank-led')
    assert.equal(llmRankServedFirst(a, [a, b], new Map()), false, '--no-llm never counts')
  })

  it('anti-pileup still wins: a family another worker holds yields to an unleased family', () => {
    assert.equal(selectDiverseNextObligation([a, b], [a, b], [a], ranks)?.key, 'b')
  })

  it('--no-llm (empty ranks) keeps the deterministic structural order', () => {
    assert.equal(
      selectDiverseNextObligation([a, b], [a, b], [])?.key,
      'b',
      'fewest family attempts',
    )
    const t1 = row('t1', '/api/v1/c', 0, 1)
    assert.equal(selectDiverseNextObligation([t1, a], [a, t1], [])?.key, 'a', 'tier first')
    const risky = row('r', '/api/v1/d/[id]', 0, 0, 'DELETE')
    assert.deepEqual(
      orderObligationsByDiversity([t1, a, b, risky]).map(o => o.key),
      ['r', 'b', 'a', 't1'],
    )
    assert.deepEqual(
      orderObligationsByDiversity([risky, b, a, t1]).map(o => o.key),
      ['r', 'b', 'a', 't1'],
      'input-order independent',
    )
  })
})

describe('yieldToCoverage backstop suggestions never mark a family touched', () => {
  it('only the claimed obligation family is touched; suggested families stay untouched for siblings', async () => {
    const ledger = new HostCoverageLedger({
      actors: [{ role: 'alice', authenticated: true }],
      oracleFamiliesFor: () => ['bola'],
      whiteBox: true,
      dynamicDiscovery: false,
    })
    ledger.seedRouteIr(
      'http://app.test',
      ['/api/v1/alpha', '/api/v1/bravo', '/api/v1/charlie'].map(pathTemplate => ({
        method: 'POST',
        pathTemplate,
        sourceFile: 'src/routes.ts',
        guardChain: ['session'],
        paramSlots: [],
      })),
    )
    const gate = new HostCompletionGate(ledger)
    const port: SwarmCoveragePort = {
      register: ledger.register.bind(ledger),
      settle: ledger.settle.bind(ledger),
      frontier: () => ledger.frontier(),
      yieldDecision: () => ledger.yieldDecision(),
      requestYieldOrComplete: id => gate.requestYieldOrComplete(id),
      claimNextObligation: id => gate.claim(id),
    }
    const board = new MinimalSwarmBoard(() => {})
    const touches: string[] = []
    const touch = board.touchFamily.bind(board)
    board.touchFamily = (workerId, family) => {
      touches.push(`${workerId}:${family}`)
      touch(workerId, family)
    }
    const counters = new Map<string, number>()
    try {
      const ranks = new Map([
        ['/api/v1/charlie', 0],
        ['/api/v1/bravo', 1],
        ['/api/v1/alpha', 2],
      ])
      gate.setFamilyPriorityRanks(ranks)
      // w2 holds the rank-0 lease but has not probed yet, so charlie heads w1's untouched suggestions.
      assert.equal(gate.claim('w2')?.kind, 'obligation')
      const next = await yieldToCoverage(
        {
          coverage: port,
          workerId: 'w1',
          signal: new AbortController().signal,
          board,
          familyPriorityRanks: ranks,
        },
        (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
      )
      assert.equal(next.kind, 'work')
      assert.equal(next.metadata.coverageWork, 'obligation:POST:/api/v1/bravo@alice')
      assert.equal(counters.get('coverage.backstop_nudge'), 1, 'untouched families were suggested')
      assert.ok(next.content.includes('/api/v1/charlie'))
      assert.deepEqual(touches, ['w1:/api/v1/bravo'], 'suggested charlie is never touched')
      const sibling = buildAdvisorySurfaceMap({
        frontier: port.frontier(),
        familyPriorityRanks: ranks,
        board,
      })
      assert.deepEqual(
        selectBackstopUntouchedFamilies(sibling).map(f => f.family),
        ['/api/v1/charlie', '/api/v1/alpha'],
        'suggested-but-unprobed families remain untouched for siblings',
      )
    } finally {
      board.dispose()
      gate.dispose()
      ledger.dispose()
    }
  })
})
