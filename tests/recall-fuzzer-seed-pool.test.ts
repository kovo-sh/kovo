/**
 * The unified fail-closed seed pool of the C103 recall-killer fuzzer (`tests/helpers/tp-scenarios/recall-fuzzer-seeds.ts`).
 *
 * - Unit: the pool merges registry records, web archetypes and single-axis covering neighbours into >= 15 deduplicated,
 *   codec-valid, `active`, runnable seeds in a deterministic order; source toggles and the fail-closed seed gate hold.
 * - Cassettes: an absent path yields zero cassette seeds; an empty cassette file yields zero; a malformed one throws.
 * - Loopback (real seam pool -> broker -> prove host -> untouched kernel): registry seeds plus a deterministic slice of
 *   quirk-derived seeds pass the strict twin-cell baseline the fuzzer applies (vuln confirms, clean rejects).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import { bodyHash16 } from '../scripts/lib/tp-scenario.ts'
import { applyMatrixEnv } from './helpers/quirk-kit/matrix-runner.ts'
import { createSeamPool } from './helpers/quirk-kit/seam-pool.ts'
import {
  loadExpandedRecallSeeds,
  quirkNeighbours,
  seedRejection,
} from './helpers/tp-scenarios/recall-fuzzer-seeds.ts'
import {
  fuzzRecallKillers,
  passingCandidates,
} from './helpers/tp-scenarios/recall-killer-mutators.ts'
import { loadScenarioCatalog, type ScenarioEntry } from './helpers/tp-scenarios/record-cell.ts'
import { scenarioTddTarget } from './helpers/quirk-kit/neutral-tokens.ts'

const scratch = mkdtempSync(join(tmpdir(), 'recall-seed-pool-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

describe('recall-fuzzer seed pool', () => {
  test('merges >= 15 deduplicated, valid, runnable seeds with consistent counts', async () => {
    const pool = await loadExpandedRecallSeeds()
    const { counts, seeds } = pool
    assert.ok(counts.total >= 15, `expected >= 15 seeds, got ${counts.total}`)
    assert.ok(counts.registry >= passingCandidates(loadScenarioCatalog()).length)
    assert.ok(counts.quirkDerived > 0)
    assert.equal(counts.cassetteDerived, 0)
    assert.equal(counts.total, seeds.length)
    assert.equal(counts.registry + counts.quirkDerived + counts.cassetteDerived, counts.total)
    assert.equal(counts.skippedInvalid, pool.skipped.length)
    assert.equal(new Set(seeds.map(s => s.stem)).size, seeds.length)
    for (const s of seeds) {
      assert.equal(seedRejection(s), null, s.stem)
      assert.ok(pool.origins.has(s.stem))
    }
  })

  test('ordering is deterministic: registry, then quirk-derived, stem-sorted within each', async () => {
    const a = await loadExpandedRecallSeeds()
    const b = await loadExpandedRecallSeeds()
    assert.deepEqual(
      a.seeds.map(s => s.stem),
      b.seeds.map(s => s.stem),
    )
    const origins = a.seeds.map(s => a.origins.get(s.stem))
    const firstQuirk = origins.indexOf('quirkDerived')
    assert.ok(firstQuirk > 0)
    assert.ok(origins.slice(firstQuirk).every(o => o === 'quirkDerived'))
    for (const slice of [a.seeds.slice(0, firstQuirk), a.seeds.slice(firstQuirk)]) {
      const stems = slice.map(s => s.stem)
      assert.deepEqual(stems, [...stems].sort())
    }
  })

  test('source toggles drop archetypes and quirk neighbours', async () => {
    const registryOnly = await loadExpandedRecallSeeds({
      includeArchetypes: false,
      includeQuirkSeeds: false,
    })
    assert.deepEqual(
      registryOnly.seeds.map(s => s.stem),
      passingCandidates(loadScenarioCatalog())
        .map(e => e.stem)
        .sort(),
    )
    assert.equal(registryOnly.counts.quirkDerived, 0)
    const withArchetypes = await loadExpandedRecallSeeds({ includeQuirkSeeds: false })
    assert.ok(withArchetypes.counts.registry > registryOnly.counts.registry)
  })

  test('quirk neighbours differ from their seed on exactly one projection axis', () => {
    const [seed] = passingCandidates(loadScenarioCatalog())
    assert.ok(seed)
    const neighbours = quirkNeighbours(seed)
    assert.ok(neighbours.length > 0)
    for (const n of neighbours) {
      assert.notEqual(n.stem, seed.stem)
      const pkMoved = n.scenario.pk !== seed.scenario.pk ? 1 : 0
      const wireMoved = Object.keys({ ...seed.scenario.wire, ...n.scenario.wire }).filter(
        k =>
          seed.scenario.wire[k as keyof typeof seed.scenario.wire] !==
          n.scenario.wire[k as keyof typeof n.scenario.wire],
      ).length
      assert.equal(pkMoved + wireMoved, 1, n.stem)
      assert.deepEqual(n.scenario.twins, seed.scenario.twins)
      assert.deepEqual(n.scenario.status, seed.scenario.status)
    }
  })

  test('the seed gate fails closed on non-active status and stem drift', () => {
    const [seed] = passingCandidates(loadScenarioCatalog())
    assert.ok(seed)
    const shadow: ScenarioEntry = {
      ...seed,
      scenario: { ...seed.scenario, status: scenarioTddTarget('no_victim_witness') },
    }
    assert.equal(seedRejection(shadow), 'status_tdd_target')
    const pk = seed.scenario.pk === 'hex16' ? 'uuid-v4' : 'hex16'
    const drifted: ScenarioEntry = { ...seed, scenario: { ...seed.scenario, pk } }
    assert.equal(seedRejection(drifted), `stem_mismatch:${bodyHash16(drifted.scenario)}`)
  })
})

describe('recall-fuzzer seed pool: cassettes', () => {
  test('an absent cassette path yields zero cassette seeds', async () => {
    const pool = await loadExpandedRecallSeeds({
      cassettesPath: join(scratch, 'missing.jsonl.gz'),
      includeQuirkSeeds: false,
    })
    assert.equal(pool.counts.cassetteDerived, 0)
    assert.ok(pool.counts.total > 0)
  })

  test('an empty cassette file yields zero; a malformed one fails closed', async () => {
    const empty = join(scratch, 'empty.jsonl')
    writeFileSync(empty, '')
    const pool = await loadExpandedRecallSeeds({ cassettesPath: empty, includeQuirkSeeds: false })
    assert.equal(pool.counts.cassetteDerived, 0)
    const bad = join(scratch, 'bad.jsonl')
    writeFileSync(bad, '{not json\n')
    await assert.rejects(loadExpandedRecallSeeds({ cassettesPath: bad, includeQuirkSeeds: false }))
  })
})

describe('recall-fuzzer seed pool: real-seam baseline', () => {
  test('registry seeds plus a quirk-derived slice pass the strict twin-cell baseline', async () => {
    const pool = await loadExpandedRecallSeeds()
    const registry = pool.seeds.filter(s => pool.origins.get(s.stem) === 'registry')
    const quirk = pool.seeds.filter(s => pool.origins.get(s.stem) === 'quirkDerived').slice(0, 8)
    applyMatrixEnv()
    const seam = await createSeamPool()
    let report
    try {
      report = await fuzzRecallKillers(seam, [...registry, ...quirk], [])
    } finally {
      await seam.dispose()
    }
    assert.deepEqual(
      report.baselineMisses.filter(m => registry.some(r => r.stem === m.seed)),
      [],
    )
    assert.ok(report.seeds.length >= 15, `expected >= 15 passing seeds, got ${report.seeds.length}`)
    assert.ok(report.seeds.some(s => quirk.some(q => q.stem === s)))
    assert.deepEqual(report.cleanTwinFps, [])
  })
})
