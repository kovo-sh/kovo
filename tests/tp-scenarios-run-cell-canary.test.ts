/**
 * C103-W1-B (M2, seam edge E3) run-cell canary: the fast twin-cell lane must be a faithful projection of the full
 * production seam. A coverage-selected set of runnable TP scenarios (greedy set cover over `ProofStep` kind x wire
 * body codec x substrate) runs both twins twice — through the fast lane (`runTwinCell`, in-process byte adapter, direct
 * `createCodingProveHost`) and through full `runCell` over the seam pool's loopback TCP listener (vault personas, the
 * seam kernel port, `FindingSink`) — and the two lanes must agree:
 *
 *   - the same verdict and the same Kernel-Input Snapshot signatures (`KIS(fast) === KIS(runCell)`: oracle, outcome,
 *     reason code, in capture order), each lane's capsules replaying to their live verdicts;
 *   - `FindingSink.confirmedPersisted` agrees with the `runCell` verdict (a clean twin persists nothing: 0 FP);
 *   - every coverage tuple of the runnable registry rides at least one canary scenario.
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
import { loadScenarioCatalog, recipeOf, type TwinMode } from './helpers/tp-scenarios/record-cell.ts'
import {
  canaryCoverageOf,
  canarySelection,
  runTwinCell,
  runTwinCellViaRunCell,
  type TwinCellResult,
} from './helpers/tp-scenarios/twin-cell.ts'

const catalog = loadScenarioCatalog()
const canary = canarySelection(catalog)
const MODES: readonly TwinMode[] = ['vuln', 'clean']

interface LanePair {
  readonly fast: TwinCellResult
  readonly runCell: TwinCellResult
}

let pool: SeamPool
let baseline: ReadonlyMap<string, number>
let pairs: readonly LanePair[]

before(async () => {
  applyMatrixEnv()
  baseline = tcpHandleCounts()
  pool = await createSeamPool()
  pairs = await Promise.all(
    canary.flatMap(e =>
      MODES.map(async mode => ({
        fast: await runTwinCell(pool, e, mode),
        runCell: await runTwinCellViaRunCell(pool, e, mode),
      })),
    ),
  )
})
after(() => pool?.dispose())

describe('tp-scenarios run-cell canary (fast lane == full runCell)', () => {
  it('the canary covers every ProofStep kind x body codec x substrate tuple of the runnable registry', t => {
    const want = new Set(
      catalog.filter(e => recipeOf(e).kind === 'runnable').flatMap(canaryCoverageOf),
    )
    const got = new Set(canary.flatMap(canaryCoverageOf))
    t.diagnostic(
      `${canary.length} scenarios cover ${got.size} tuples: ${[...got].sort().join(', ')}`,
    )
    assert.ok(want.size > 0)
    assert.deepEqual(
      [...want].filter(k => !got.has(k)),
      [],
    )
    assert.equal(pairs.length, canary.length * MODES.length)
  })

  it('both lanes reach the same verdict and the same KIS signatures', () => {
    for (const { fast, runCell } of pairs) {
      assert.equal(runCell.prove.confirmed, fast.prove.confirmed, runCell.cellId)
      assert.equal(runCell.prove.reasonCode, fast.prove.reasonCode, runCell.cellId)
      assert.deepEqual(runCell.kis, fast.kis, `${runCell.cellId}: KIS(fast) != KIS(runCell)`)
      assert.equal(runCell.gate, fast.gate, runCell.cellId)
    }
  })

  it('FindingSink.confirmedPersisted agrees with every runCell verdict (clean twins persist nothing)', () => {
    for (const { runCell } of pairs) {
      const persisted = runCell.confirmedPersisted ?? assert.fail(`${runCell.cellId}: no sink`)
      assert.equal(persisted > 0, runCell.prove.confirmed, runCell.cellId)
      if (runCell.mode === 'clean') assert.equal(persisted, 0, runCell.cellId)
    }
  })

  it('0 TCP handles outlive the pool', async () => {
    await pool.dispose()
    assert.deepEqual(await settledTcpHandleLeaks(baseline), {})
  })
})
