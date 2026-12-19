/**
 * C103-W1-B (M2) TP scenario smoke shard: the lowest-hash `active` scenario of every `TpFamily` that has one, both
 * twins through the twin-cell fast lane (`runTwinCell`: in-process seam-pool byte adapter -> real broker + fact log ->
 * `createCodingProveHost` -> untouched kernel), inside a 1.5s CPU budget. The selection is derived from the registry,
 * never listed: a newly `active` family joins on its own. A family whose lowest `active` scenario has no spine recipe
 * yet is reported as a `todo` (never run as a vacuous pass).
 */
import assert from 'node:assert/strict'
import { after, before, describe, it } from 'node:test'
import { applyMatrixEnv } from './helpers/quirk-kit/matrix-runner.ts'
import {
  createSeamPool,
  settledTcpHandleLeaks,
  tcpHandleCounts,
  type SeamPool,
} from './helpers/quirk-kit/seam-pool.ts'
import { checkShardBudget, measureShardCost } from './helpers/shard-cpu-budget.ts'
import { loadScenarioCatalog } from './helpers/tp-scenarios/record-cell.ts'
import {
  runTwinCell,
  smokeSelection,
  type TwinCellResult,
} from './helpers/tp-scenarios/twin-cell.ts'

/** The smoke shard's CPU-time budget (user + system of the cells; wall time reported, never asserted). */
const SMOKE_BUDGET_MS = 1500

const selection = smokeSelection(loadScenarioCatalog())

let pool: SeamPool
let baseline: ReadonlyMap<string, number>
let cells: readonly TwinCellResult[]
let cost: Parameters<typeof checkShardBudget>[0]

before(async () => {
  applyMatrixEnv()
  baseline = tcpHandleCounts()
  pool = await createSeamPool()
  const measured = await measureShardCost(() =>
    Promise.all(
      selection.runnable.flatMap(e => [
        runTwinCell(pool, e, 'vuln'),
        runTwinCell(pool, e, 'clean'),
      ]),
    ),
  )
  cells = measured.result
  cost = measured.cost
})
after(() => pool?.dispose())

describe('tp-scenarios smoke shard (fast lane, untouched kernel)', () => {
  it('selects one lowest-hash active scenario per family and runs both twins', () => {
    assert.ok(selection.runnable.length > 0, 'no runnable active scenario')
    const families = selection.runnable.map(e => e.scenario.family)
    assert.equal(new Set(families).size, families.length)
    assert.equal(cells.length, selection.runnable.length * 2)
  })

  it('every vuln twin confirms and every clean twin is a 0-FP kernel rejection', () => {
    for (const c of cells) {
      assert.equal(c.gate, 'gated', c.cellId)
      assert.equal(c.prove.confirmed, c.mode === 'vuln', `${c.cellId}: ${c.prove.reasonCode}`)
    }
  })

  for (const { entry, reason } of selection.unsupported)
    it(`${entry.scenario.family} (${entry.stem}) has a spine recipe`, {
      todo: `lowest active ${entry.scenario.family} scenario is unsupported: ${reason}`,
    })

  it(`finishes inside its ${SMOKE_BUDGET_MS}ms CPU-time budget`, t => {
    const budget = checkShardBudget(cost, SMOKE_BUDGET_MS)
    t.diagnostic(`${cells.length} cells, ${budget.message}`)
    assert.ok(budget.ok, budget.message)
  })

  it('the fast lane dials no TCP: in-process exchanges only, 0 handles outlive the pool', async () => {
    assert.ok(pool.inProcessExchanges() > 0)
    assert.equal(pool.unboundHits(), 0)
    await pool.dispose()
    assert.deepEqual(await settledTcpHandleLeaks(baseline), {})
  })
})
