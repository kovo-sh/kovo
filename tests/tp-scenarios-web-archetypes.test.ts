/**
 * C103-RECALL-HUNT C1: the 10 web / browser / form archetypes mirroring the top blocked web patterns of the 32-app
 * recall triage, each a paired vulnerable + clean twin over real HTTP bytes on the twin-cell fast lane (`runTwinCell`:
 * `recordApp` -> real broker + fact log -> `createCodingProveHost` -> untouched kernel).
 *
 * Gates (every cell also passes `judgeTwinCell`: reachability, wire axes fired, sound bilateral ledger, KIS round trip):
 *   - every clean twin is a non-vacuous kernel rejection: 0/10 FP today;
 *   - a `gated` archetype's vulnerable twin confirms today;
 *   - a `pending` archetype's vulnerable twin runs in shadow and prints `RECALL_PENDING` (still rejected) or
 *     `RECALL_FLIPPED` (its wave landed: flip the item's recall arm to `gated`) with its `expectedPendingWave`;
 *   - the whole paired run finishes in < 10s wall time.
 * Archetypes are auto-discovered from `helpers/tp-scenarios/web-archetypes/*.ts` (one file per item, no registry hub).
 */
import assert from 'node:assert/strict'
import { after, before, describe, it } from 'node:test'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import {
  createSeamPool,
  settledTcpHandleLeaks,
  tcpHandleCounts,
  type SeamPool,
} from './helpers/quirk-kit/seam-pool.ts'
import { recipeOf } from './helpers/tp-scenarios/record-cell.ts'
import { runTwinCell, type TwinCellResult } from './helpers/tp-scenarios/twin-cell.ts'
import {
  formatRecallProgress,
  type LoadedArchetype,
  loadWebArchetypes,
  recallProgressOf,
} from './helpers/tp-scenarios/web-archetype.ts'

const EXPECTED_ARCHETYPES = 10
const WALL_BUDGET_MS = 10_000

interface ArchetypePair {
  readonly item: LoadedArchetype
  readonly vuln: TwinCellResult
  readonly clean: TwinCellResult
}

let pool: SeamPool
let baseline: ReadonlyMap<string, number>
let items: readonly LoadedArchetype[]
let pairs: readonly ArchetypePair[]
let wallMs: number

before(async () => {
  items = await loadWebArchetypes()
  baseline = tcpHandleCounts()
  pool = await createSeamPool()
  const started = performance.now()
  pairs = await Promise.all(
    items.map(async item => ({
      item,
      vuln: await runTwinCell(pool, item.entry, 'vuln'),
      clean: await runTwinCell(pool, item.entry, 'clean'),
    })),
  )
  wallMs = performance.now() - started
})
after(() => pool?.dispose())

describe('tp-scenarios web archetypes (paired vuln + clean twin, real HTTP, untouched kernel)', () => {
  it(`discovers ${EXPECTED_ARCHETYPES} distinct runnable archetypes`, () => {
    assert.equal(items.length, EXPECTED_ARCHETYPES)
    assert.equal(new Set(items.map(i => i.entry.stem)).size, items.length, 'duplicate projection')
    assert.equal(new Set(items.map(i => i.archetype.pattern)).size, items.length)
    for (const { archetype, entry } of items)
      assert.equal(recipeOf(entry).kind, 'runnable', `${archetype.slug}: no spine recipe`)
  })

  it('every clean twin is a 0-FP kernel rejection (0/10)', () => {
    const fp = pairs.filter(p => p.clean.prove.confirmed).map(p => p.item.archetype.slug)
    assert.deepEqual(fp, [], `clean-twin FP: ${fp.join(', ')}`)
    for (const { clean } of pairs) assert.equal(clean.gate, 'gated', clean.cellId)
  })

  it('gated vulnerable twins confirm; pending ones report RECALL_PENDING / RECALL_FLIPPED', t => {
    for (const { item, vuln } of pairs) {
      t.diagnostic(formatRecallProgress(item.archetype, vuln))
      if (item.archetype.recall.kind === 'gated')
        assert.ok(vuln.prove.confirmed, `${vuln.cellId}: ${vuln.prove.reasonCode}`)
      if (item.archetype.recall.kind === 'open_policy')
        assert.equal(vuln.prove.reasonCode, 'effect_policy_open', vuln.cellId)
    }
    const flipped = pairs.filter(
      p => recallProgressOf(p.item.archetype, p.vuln) === 'RECALL_FLIPPED',
    )
    t.diagnostic(
      `${flipped.length} pending archetype(s) flipped: promote their recall arm to gated`,
    )
  })

  it(`runs all ${EXPECTED_ARCHETYPES * 2} cells inside ${WALL_BUDGET_MS}ms wall time`, t => {
    t.diagnostic(`${pairs.length * 2} cells in ${Math.round(wallMs)}ms`)
    checkPerfBudget({
      file: import.meta.filename,
      name: 'paired-web-archetypes',
      ms: wallMs,
      budgetMs: WALL_BUDGET_MS,
    })
  })

  it('0 TCP handles outlive the pool', async () => {
    await pool.dispose()
    assert.deepEqual(await settledTcpHandleLeaks(baseline), {})
  })
})
