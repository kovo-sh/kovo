/**
 * Each explore round runs on its own lab fork, so two personas that reach one route in different rounds never meet in one
 * fork (Rung 1, hermetic, `$0`, over the real hop tap, `RunSurfaceAdapter` and checkpoint). Forks of one attested `S_0`
 * join on "both were served" and "both wrote"; a status split still needs one fork, because a record created in a fork
 * does not exist in the next.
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
import {
  parseSurfaceCheckpoint,
  surfaceCheckpointOf,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { tappedHop } from './helpers/route-hops.ts'

const TARGET = 'http://app-a.test'
type Dial = NonNullable<RuntimeHttpRequest['forkDial']>
type Send = readonly [persona: string, status: number]

const fork = (forkId: string, s0Epoch: string | null = 's0-a'): Dial => ({
  forkId,
  loopbackOrigin: 'http://127.0.0.1:9',
  canonicalOrigin: TARGET,
  s0Epoch,
  templateId: null,
})

function surface(t: TestContext) {
  const plane = mkdtempSync(join(tmpdir(), 'kovo-s0-epoch-'))
  t.after(() => rmSync(plane, { recursive: true, force: true }))
  const posted: string[] = []
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    target: TARGET,
    ledger,
    counter: () => {},
    personas: ['alice', 'bob'].map(id => ({ id, authenticated: true })),
    onAnomaly: a => void posted.push(`${a.kind} ${a.exchangeIds.join(',')}`),
  })
  let seq = 0
  let round = 0
  /** One explore round on `dial` (`null`: the live target); returns the differentials it surfaced. */
  const explore = (op: string, dial: Dial | null, ...sends: readonly Send[]): string[] => {
    const [method = '', path = ''] = op.split(' ')
    const exchanges = sends.map(([persona, status]) => {
      const exchangeId = `x${(seq += 1)}`
      const spec = {
        url: `${TARGET}${path}`,
        method,
        persona,
        status,
        exchangeId,
        round: 0,
      } as const
      adapter.recordHop(tappedHop({ ...spec, req: dial === null ? {} : { forkDial: dial } }))
      const body = {
        ...{ bytes: 2, preview: '{}', bodyDigest: `sha256:${seq}`, foreignCanaryHits: [] },
        universe: egressUniverseOf(dial),
      }
      return { exchangeId, persona, method, path, status, ...body }
    })
    const roundId = `r${(round += 1)}`
    return adapter
      .foldExplore({ workerId: 'w1', roundId, exchanges, personaCount: 2, plane })
      .facts.map(f => f.kind)
  }
  const coverage = () => adapter.coverage().open_operations.map(r => r.personaCoverage)
  return { explore, posted, coverage, ledger }
}

describe('TP: forks of one S_0 join across rounds', () => {
  test('two personas served on one route in two rounds are cross-persona', t => {
    const s = surface(t)
    s.explore('GET /messages/1/change', fork('f1'), ['alice', 200])
    assert.deepEqual(s.coverage(), ['single_persona_2xx'])
    s.explore('GET /messages/1/change', fork('f2'), ['bob', 200])
    assert.deepEqual(s.coverage(), ['cross_persona_2xx'])
  })

  test('two personas writing in two rounds post one lead, which later rounds never repeat', t => {
    const s = surface(t)
    assert.deepEqual(s.explore('POST /items', fork('f1'), ['alice', 201]), [])
    assert.deepEqual(s.explore('POST /items', fork('f2'), ['bob', 201]), ['multi_persona_write'])
    assert.deepEqual(s.explore('POST /items', fork('f3'), ['alice', 201]), [])
    assert.deepEqual(s.posted, ['multi_persona_write x1,x2'])
  })
})

describe('clean twin: what one fork holds never speaks for another', () => {
  test('a record created in one fork and missing from the next is no status split', t => {
    const s = surface(t)
    s.explore('GET /items/99', fork('f1'), ['alice', 200])
    assert.deepEqual(s.explore('GET /items/99', fork('f2'), ['bob', 404]), [])
    assert.deepEqual(s.posted, [])
    assert.deepEqual(s.coverage(), ['single_persona_2xx'])
    // The same answers inside one fork are a split.
    assert.deepEqual(s.explore('GET /items/99', fork('f1'), ['bob', 404]), ['principal_split'])
  })

  const APART: readonly (readonly [string, Dial | null, Dial | null])[] = [
    ['two S_0', fork('f1', 's0-a'), fork('f2', 's0-b')],
    ['an unread S_0', fork('f1', null), fork('f2', null)],
    ['a fork and the live target', fork('f1'), null],
  ]
  for (const [name, a, b] of APART)
    test(`${name} never join`, t => {
      const s = surface(t)
      s.explore('POST /items', a, ['alice', 201])
      assert.deepEqual(s.explore('POST /items', b, ['bob', 201]), [])
      assert.deepEqual(s.posted, [])
      assert.deepEqual(s.coverage(), ['single_persona_2xx'])
    })
})

describe('checkpoint', () => {
  /** The universe the only answer of a checkpoint reads back as, with `edit` applied to its saved row. */
  const readBack = (t: TestContext, edit: (universe: Record<string, unknown>) => void): unknown => {
    const s = surface(t)
    s.explore('GET /items/1', fork('f1'), ['alice', 200])
    const body = JSON.parse(JSON.stringify(surfaceCheckpointOf(s.ledger.snapshot())))
    edit(body.operations[0].answers[0].universe)
    const read = parseSurfaceCheckpoint(body)
    assert.ok(read.kind === 'loaded')
    return read.surface.operations[0]?.answers[0]?.universe
  }

  test('a fork keeps the S_0 it was cloned from', t => {
    const baselineEpoch = { kind: 'attested', id: 's0-a' }
    assert.deepEqual(
      readBack(t, () => {}),
      { kind: 'fork', forkId: 'f1', baselineEpoch },
    )
  })

  test('a row saved before it named one reads as unread', t => {
    const universe = readBack(t, u => void delete u['baselineEpoch'])
    assert.deepEqual(universe, { kind: 'fork', forkId: 'f1', baselineEpoch: { kind: 'unread' } })
  })
})
