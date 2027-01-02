/**
 * Answers are compared only within the universe that drew them (Rung 1, hermetic, `$0`), over the real hop tap and
 * `RunSurfaceAdapter`: a fork's answer never pairs with the live target's or another fork's, and every split or shared write
 * inside one universe still posts its lead.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { egressUniverseOf } from '../src/server/core/ids/exchange-universe.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { openOpOf } from '../src/server/engine/coding-swarm/unproved-operations.ts'
import { tappedHop } from './helpers/route-hops.ts'

const TARGET = 'http://app-a.test'
/** Persona, status and the universe that answered: `live`, a fork id, or `untapped` (no hop reached the tap). */
type Send = readonly [persona: string, status: number, universe: string]

function surface(t: TestContext) {
  const plane = mkdtempSync(join(tmpdir(), 'kovo-universe-'))
  t.after(() => rmSync(plane, { recursive: true, force: true }))
  const posted: string[] = []
  const counts: Record<string, number> = {}
  const adapter = new RunSurfaceAdapter({
    target: TARGET,
    ledger: new RunSurfaceLedger(),
    counter: (name, n = 1) => void (counts[name] = (counts[name] ?? 0) + n),
    personas: ['alice', 'bob'].map(id => ({ id, authenticated: true })),
    onAnomaly: a => void posted.push(`${a.kind} ${a.exchangeIds.join(',')}`),
  })
  let seq = 0
  let round = 0
  /** One explore round; returns the differentials it newly opened. */
  const explore = (method: string, path: string, sends: readonly Send[]): string[] => {
    const exchanges = sends.map(([persona, status, universe]) => {
      const exchangeId = `x${(seq += 1)}`
      const forkDial = { forkId: universe } as RuntimeHttpRequest['forkDial']
      const req = universe === 'live' ? {} : { forkDial }
      const spec = {
        url: `${TARGET}${path}`,
        method,
        persona,
        status,
        exchangeId,
        round: 0,
      } as const
      if (universe !== 'untapped') adapter.recordHop(tappedHop({ ...spec, req }))
      const body = {
        ...{ bytes: 2, preview: '{}', bodyDigest: `sha256:${seq}`, foreignCanaryHits: [] },
        universe: egressUniverseOf(req.forkDial),
      }
      return { exchangeId, persona, method, path, status, ...body }
    })
    const roundId = `r${(round += 1)}`
    const fold = { workerId: 'w1', roundId, exchanges, personaCount: 2, plane }
    return adapter.foldExplore(fold).facts.map(f => f.kind)
  }
  const crossPersona = () =>
    adapter
      .coverage()
      .open_operations.filter(r => r.personaCoverage === 'cross_persona_2xx')
      .map(r => `${openOpOf(r)} ${r.servedOwners.map(s => s.prober).join(',')}`)
  return { explore, posted, counts, crossPersona }
}

describe('clean twin: no lead pairs two universes', () => {
  const PAIRS = [
    ['live', 'fork-1'],
    ['fork-1', 'fork-2'],
    ['live', 'untapped'],
    ['untapped', 'untapped'],
  ] as const
  for (const [a, b] of PAIRS)
    test(`${a} against ${b}`, t => {
      const s = surface(t)
      const status = [
        ['alice', 200, a],
        ['bob', 403, b],
      ] as const
      const write = [
        ['alice', 200, a],
        ['bob', 200, b],
      ] as const
      assert.deepEqual(s.explore('GET', '/api/reports', status), [])
      assert.deepEqual(s.explore('POST', '/api/items', write), [])
      assert.deepEqual(s.posted, [])
      assert.deepEqual(s.crossPersona(), [])
      const untapped = [a, b].filter(u => u === 'untapped').length * 2
      assert.equal(s.counts['route_ledger.universe_unattested'] ?? 0, untapped)
    })
})

describe('TP: one universe still shows its differentials', () => {
  for (const universe of ['live', 'fork-1'])
    test(universe, t => {
      const s = surface(t)
      s.explore('GET', '/api/reports', [['alice', 200, universe]])
      assert.deepEqual(s.explore('GET', '/api/reports', [['bob', 403, universe]]), [
        'principal_split',
      ])
      const write = [
        ['alice', 200, universe],
        ['bob', 200, universe],
      ] as const
      assert.deepEqual(s.explore('POST', '/api/items', write), ['multi_persona_write'])
      assert.deepEqual(s.posted, ['principal_split x1,x2', 'multi_persona_write x3,x4'])
      assert.deepEqual(s.crossPersona(), ['POST /api/items alice,bob'])
    })

  test('a fork answer drawn first never hides the live split, and each split surfaces once', t => {
    const s = surface(t)
    const split = (universe: string) =>
      [
        ['alice', 200, universe],
        ['bob', 403, universe],
      ] as const
    assert.deepEqual(s.explore('GET', '/api/reports', [['bob', 403, 'fork-1']]), [])
    assert.deepEqual(s.explore('GET', '/api/reports', split('live')), ['principal_split'])
    assert.deepEqual(s.explore('GET', '/api/reports', split('fork-1')), ['principal_split'])
    assert.deepEqual(s.explore('GET', '/api/reports', split('live')), [])
    assert.deepEqual(s.posted, ['principal_split x2,x3'])
  })
})
