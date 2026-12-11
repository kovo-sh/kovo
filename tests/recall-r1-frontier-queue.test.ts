/**
 * Recall Lever 1 — declared chain hops & open chain hypotheses (fast, hermetic, behavioral).
 *
 * Pins, through runtime behavior only (no source-text assertions): declared `Hop N` trajectories
 * parse into chain hops, and open chain hypotheses report the stalled endpoint while hop-less
 * suspects are skipped. (The frontier-scheduler wave-progress pins retired with the module.)
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  deriveOpenChainHypotheses,
  parseDeclaredChainHops,
  type WorldGraphFactInput,
} from '../src/server/discovery/graph/world-graph.ts'

const ORIGIN = 'https://app.example.test'
const THREE_HOP = 'Hop 1 (GET /api/v1/alpha, svc/a.ts:10, read) -> Hop 2 (POST /api/v1/beta, svc/b.ts:20, write) -> Hop 3 (GET /api/v1/gamma, svc/c.ts:30, read)'

function chainFact(i: number, hops = 4): WorldGraphFactInput {
  const routes = ['alpha', 'beta', 'gamma', 'delta', 'epsilon'].slice(0, hops)
  const trajectory = routes.map((r, h) => `Hop ${h + 1} (${h % 2 ? 'POST' : 'GET'} /api/v1/${r}, svc/${r}.ts:${10 + h}, sink)`).join(' -> ')
  return {
    id: `fact-chain-${String.fromCharCode(97 + i)}`, origin: ORIGIN, kind: 'code_audit_suspect',
    summary: `Cross-tenant export trajectory through a weak ownership boundary across the reporting service: ${trajectory}`,
    data: { subkind: 'code_audit_suspect', hypothesis: trajectory },
  }
}

test('(d) parseDeclaredChainHops reads the generic Hop N trajectory format', () => {
  const hops = parseDeclaredChainHops(THREE_HOP)
  assert.deepEqual(hops.map(h => [h.hop, h.method, h.endpoint]), [[1, 'GET', '/api/v1/alpha'], [2, 'POST', '/api/v1/beta'], [3, 'GET', '/api/v1/gamma']])
  assert.deepEqual(parseDeclaredChainHops('no trajectory here'), [])
  assert.equal(parseDeclaredChainHops('Hop 1 then Hop 99 then Hop 2').length, 2, 'out-of-range hop numbers are ignored')
})

test('(d) open chain hypotheses report the first declared hop as stalled; hop-less suspects are skipped', () => {
  const open = deriveOpenChainHypotheses({ suspects: [chainFact(0)] })
  assert.equal(open.length, 1)
  const chain = open[0]!
  assert.equal(chain.declaredHops, 4)
  assert.equal(chain.stalledEndpoint, 'GET /api/v1/alpha')
  assert.ok(chain.nextHop?.includes('/api/v1/alpha'))

  const hopless = { ...chainFact(1), summary: 'no trajectory', data: { hypothesis: 'none' } }
  assert.deepEqual(deriveOpenChainHypotheses({ suspects: [hopless] }), [], 'suspects without declared hops are not open')
})
