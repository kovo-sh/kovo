/**
 * C103-W1-B (M2) full TP scenario parity runner: every `tests/parity/tp-scenarios/` record the twin-cell spine has a
 * recipe for, both twins through the fast lane (`runTwinCell`: in-process seam-pool byte adapter -> real broker + fact
 * log -> `createCodingProveHost` -> untouched kernel), sharded by `TpFamily` (one `describe` per family).
 *
 *   gates   every cell is valid (fixture reached, every wire axis fired, sound bilateral `SubstrateLedger`, KIS round
 *           trip); every clean twin is a non-vacuous, non-structural kernel rejection (0 FP); every `active` vuln twin
 *           confirms; a `tdd_target` vuln twin is shadowed (reported as a promotion candidate once it confirms).
 *   meta    the 0-FP gate itself rejects a confirmed clean twin and an unsound clean ledger (a gate that cannot fail
 *           proves nothing).
 *   census  every record is either runnable or `unsupported` with a closed reason (diagnostic per reason).
 *   budget  `checkShardBudget` against a CPU budget scaled by the runnable cell count (the smoke shard's fixed warm-up
 *           budget + a per-cell allowance), so a record gaining a recipe grows the budget with it; 0 TCP handles
 *           outlive the pool. `scripts/fast-test-timings.json` is a whole-file wall-time scheduling hint (seeded at the
 *           floor before enqueue), never a CPU budget for the cells.
 */
import assert from 'node:assert/strict'
import { after, before, describe, it } from 'node:test'
import { TP_FAMILIES } from '../scripts/lib/tp-scenario.ts'
import { applyMatrixEnv } from './helpers/quirk-kit/matrix-runner.ts'
import {
  createSeamPool,
  settledTcpHandleLeaks,
  tcpHandleCounts,
  type SeamPool,
} from './helpers/quirk-kit/seam-pool.ts'
import { checkShardBudget, measureShardCost } from './helpers/shard-cpu-budget.ts'
import { loadScenarioCatalog, recipeOf } from './helpers/tp-scenarios/record-cell.ts'
import {
  InvalidTwinCell,
  judgeTwinCell,
  runTwinCell,
  type TwinCellResult,
} from './helpers/tp-scenarios/twin-cell.ts'

const catalog = loadScenarioCatalog()
const runnable = catalog.filter(e => recipeOf(e).kind === 'runnable')

/** Fixed CPU cost of the pool + first cells (the smoke shard's budget), plus a per-cell CPU allowance (~2x measured). */
const WARMUP_BUDGET_MS = 1500
const PER_CELL_BUDGET_MS = 100
const budgetMs = WARMUP_BUDGET_MS + PER_CELL_BUDGET_MS * runnable.length * 2

let pool: SeamPool
let baseline: ReadonlyMap<string, number>
let cells: readonly (TwinCellResult | { readonly cellId: string; readonly error: string })[]
let cost: Parameters<typeof checkShardBudget>[0]

before(async () => {
  applyMatrixEnv()
  baseline = tcpHandleCounts()
  pool = await createSeamPool()
  const measured = await measureShardCost(() =>
    Promise.all(
      runnable.flatMap(e =>
        (['vuln', 'clean'] as const).map(mode =>
          runTwinCell(pool, e, mode).catch((err: unknown) => ({
            cellId: `${e.stem}:${mode}`,
            error: err instanceof Error ? err.message : String(err),
          })),
        ),
      ),
    ),
  )
  cells = measured.result
  cost = measured.cost
})
after(() => pool?.dispose())

const scored = (): TwinCellResult[] => cells.filter((c): c is TwinCellResult => !('error' in c))

describe('tp-scenarios parity: registry census', () => {
  it('every record is runnable or unsupported with a closed reason', t => {
    const reasons = new Map<string, number>()
    for (const e of catalog) {
      const r = recipeOf(e)
      const key = r.kind === 'runnable' ? `runnable:${e.scenario.status.kind}` : r.reason
      reasons.set(key, (reasons.get(key) ?? 0) + 1)
    }
    for (const [k, n] of [...reasons].sort()) t.diagnostic(`${k}: ${n}`)
    assert.ok(runnable.length > 0)
    assert.equal(
      [...reasons.values()].reduce((a, b) => a + b, 0),
      catalog.length,
    )
  })

  it('every cell is valid and passes its gate (no invalid cell, no verdict breach)', () => {
    const failed = cells.filter(c => 'error' in c)
    assert.deepEqual(failed, [])
    assert.equal(cells.length, runnable.length * 2)
    assert.equal(pool.unboundHits(), 0)
  })
})

for (const family of TP_FAMILIES) {
  const mine = runnable.filter(e => e.scenario.family === family)
  if (mine.length === 0) continue
  describe(`tp-scenarios parity shard: ${family}`, () => {
    const familyCells = () => scored().filter(c => c.entry.scenario.family === family)

    it('0 FP: every clean twin is a kernel rejection', () => {
      const cleans = familyCells().filter(c => c.mode === 'clean')
      assert.equal(cleans.length, mine.length)
      for (const c of cleans) assert.equal(c.prove.confirmed, false, c.cellId)
    })

    it('every active vuln twin confirms; tdd_target vuln twins stay in shadow', t => {
      const vulns = familyCells().filter(c => c.mode === 'vuln')
      assert.equal(vulns.length, mine.length)
      for (const c of vulns) {
        if (c.entry.scenario.status.kind === 'active')
          assert.equal(c.prove.confirmed, true, c.cellId)
        if (c.gate === 'promotion_candidate') t.diagnostic(`promotion candidate: ${c.entry.stem}`)
      }
    })

    it('KIS: every vuln twin that reached the kernel persisted replayable capsules', () => {
      for (const c of familyCells().filter(x => x.mode === 'vuln' && x.prove.confirmed))
        assert.ok(c.kis.length > 0, `${c.cellId}: no KIS capsule`)
    })
  })
}

describe('tp-scenarios parity: 0-FP meta gate', () => {
  const sample = () => scored().find(c => c.mode === 'clean')!

  it('a confirmed clean twin is rejected by the judge', () => {
    const clean = sample()
    const forged: TwinCellResult = {
      ...clean,
      prove: { ...clean.prove, confirmed: true },
      outcome: { ...clean.outcome, confirmed: true, round1Confirmed: true },
    }
    const reached = { kind: 'reached', served: 1 } as const
    const allFired = { unfired: () => [] }
    assert.throws(() => judgeTwinCell(forged, reached, allFired, []), /VACUOUS-CLEAN/)
  })

  it('a clean twin whose fixture served the flaw (or never fired its delta) is an invalid cell', () => {
    const clean = sample()
    const reached = { kind: 'reached', served: 1 } as const
    const allFired = { unfired: () => [] }
    const leaked = { ...clean, ledger: { ...clean.ledger, flawServedProbe: 1 } }
    assert.throws(() => judgeTwinCell(leaked, reached, allFired, []), InvalidTwinCell)
    const inert = { ...clean, ledger: { ...clean.ledger, deltaFired: 0 } }
    assert.throws(() => judgeTwinCell(inert, reached, allFired, []), InvalidTwinCell)
    const unsettled = { ...clean, ledger: { ...clean.ledger, outboundFetchesDispatched: 1 } }
    assert.throws(() => judgeTwinCell(unsettled, reached, allFired, []), InvalidTwinCell)
  })
})

describe('tp-scenarios parity: budget + handles', () => {
  it(`finishes inside its ${budgetMs}ms cell-scaled CPU-time budget`, t => {
    const check = checkShardBudget(cost, budgetMs)
    t.diagnostic(`${cells.length} cells, ${check.message}`)
    assert.ok(check.ok, check.message)
  })

  it('the fast lane dials no TCP: 0 handles outlive the pool', async () => {
    assert.ok(pool.inProcessExchanges() > 0)
    await pool.dispose()
    assert.deepEqual(await settledTcpHandleLeaks(baseline), {})
  })
})
